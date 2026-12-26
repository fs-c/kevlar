// An LLVM pass for deobf lift: moves the computations that only feed "sinks" into functions of
// their own, so that the lifted function shows what it does and not the hash junk around it.
//
// A sink is a store of a register to the state (the first argument) or the condition of a
// conditional branch. An instruction is moved if it has no side effects, cannot trap, does not
// read memory, is no phi, and every use of it is by a moved instruction or a sink. What it is
// computed from (phis, loads, calls, arguments) stays and becomes the argument of the function:
//
//   - the stores of the state in a row (between instructions that are not such stores or moved
//     ones) become `call void @regs_BLOCK_N(ptr %state, ...)`, which stores them;
//   - the condition of a branch, where moving it moves more than MinCondition instructions,
//     becomes `call i1 @check_BLOCK(...)`.
//
// The functions are noinline and compute exactly what the instructions did, at the place of
// the sink instead of where they were: since the instructions are pure and cannot trap, that
// changes nothing that the function does.
//
// Usage: opt -load-pass-plugin=sinks.so -passes=deobf-sinks

#include <optional>

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SetVector.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Plugins/PassPlugin.h"
#include "llvm/Transforms/Utils/ValueMapper.h"

using namespace llvm;

namespace {

constexpr unsigned MinCondition = 4;

bool movable(const Instruction &I) {
  if (I.getType()->isVoidTy() || isa<PHINode>(I) || I.isTerminator() || I.mayHaveSideEffects() || I.mayReadFromMemory())
    return false;
  if (const auto *call = dyn_cast<CallBase>(&I)) {
    // Intrinsics such as fshl, and functions such as the conditions lift outlines.
    return call->doesNotAccessMemory() && call->willReturn() && call->doesNotThrow() && !call->isConvergent();
  }
  return isSafeToSpeculativelyExecute(&I);
}

// The offset of a pointer from the state, if it is the state plus a constant.
std::optional<int64_t> stateOffset(const Value *pointer, const Argument *state, const DataLayout &DL) {
  if (pointer == state)
    return 0;
  if (const auto *gep = dyn_cast<GEPOperator>(pointer)) {
    APInt offset(64, 0);
    if (gep->getPointerOperand() == state && gep->accumulateConstantOffset(DL, offset))
      return offset.getSExtValue();
  }
  return std::nullopt;
}

struct Sinks : PassInfoMixin<Sinks> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    bool changed = false;
    SmallVector<Function *> functions;
    for (Function &F : M)
      if (!F.isDeclaration() && F.getName().starts_with("sub_") && F.arg_size() >= 1 && F.getArg(0)->getType()->isPointerTy())
        functions.push_back(&F);
    for (Function *F : functions)
      changed |= runOn(*F);
    return changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
  }

  bool runOn(Function &F) {
    Module &M = *F.getParent();
    const DataLayout &DL = M.getDataLayout();
    Argument *state = F.getArg(0);

    auto isWriteback = [&](const Instruction *I) {
      auto *store = dyn_cast<StoreInst>(I);
      return store && !store->isVolatile() && stateOffset(store->getPointerOperand(), state, DL).has_value();
    };
    auto sinkUse = [&](const Use &U) {
      auto *user = cast<Instruction>(U.getUser());
      if (auto *store = dyn_cast<StoreInst>(user))
        return isWriteback(store) && U.getOperandNo() == 0;
      if (auto *br = dyn_cast<CondBrInst>(user))
        return U.get() == br->getCondition();
      return false;
    };

    // The instructions to move: the largest set where every use is a moved one or a sink.
    DenseSet<Instruction *> moved;
    for (Instruction &I : instructions(F))
      if (movable(I))
        moved.insert(&I);
    for (bool again = true; again;) {
      again = false;
      for (Instruction &I : instructions(F)) {
        if (!moved.contains(&I))
          continue;
        for (const Use &U : I.uses()) {
          auto *user = dyn_cast<Instruction>(U.getUser());
          if (!user || (!moved.contains(user) && !sinkUse(U))) {
            moved.erase(&I);
            again = true;
            break;
          }
        }
      }
    }

    unsigned number = 0;
    bool changed = false;
    // The instructions a set of values is computed from, in an order that computes them, and
    // the values from outside that they read.
    auto slice = [&](ArrayRef<Value *> values, SmallVectorImpl<Instruction *> &order, SetVector<Value *> &roots) {
      DenseSet<Instruction *> seen;
      SmallVector<std::pair<Instruction *, unsigned>> stack;
      for (Value *v : values) {
        auto *I = dyn_cast<Instruction>(v);
        if (!I || !moved.contains(I)) {
          if (!isa<Constant>(v))
            roots.insert(v);
          continue;
        }
        if (!seen.insert(I).second)
          continue;
        stack.push_back({I, 0});
        while (!stack.empty()) {
          auto &[J, next] = stack.back();
          if (next < J->getNumOperands()) {
            Value *op = J->getOperand(next++);
            auto *K = dyn_cast<Instruction>(op);
            if (K && moved.contains(K)) {
              if (seen.insert(K).second)
                stack.push_back({K, 0});
            } else if (!isa<Constant>(op) && !isa<BasicBlock>(op) && !isa<MetadataAsValue>(op)) {
              roots.insert(op);
            }
            continue;
          }
          order.push_back(J);
          stack.pop_back();
        }
      }
    };
    // A function that computes the values and gives them to finish, called at the sink.
    auto outline = [&](StringRef name, Type *result, bool takesState, ArrayRef<Value *> values,
                       function_ref<Value *(IRBuilder<> &, Argument *, ArrayRef<Value *>)> finish) {
      SmallVector<Instruction *> order;
      SetVector<Value *> roots;
      slice(values, order, roots);
      SmallVector<Type *> types;
      if (takesState)
        types.push_back(state->getType());
      for (Value *r : roots)
        types.push_back(r->getType());
      auto *type = FunctionType::get(result, types, false);
      Function *G = Function::Create(type, GlobalValue::InternalLinkage, name, M);
      G->addFnAttr(Attribute::NoInline);
      G->addFnAttr(Attribute::NoUnwind);
      G->addFnAttr(Attribute::WillReturn);
      G->setMemoryEffects(takesState ? MemoryEffects::argMemOnly(ModRefInfo::Mod) : MemoryEffects::none());
      auto *entry = BasicBlock::Create(M.getContext(), "entry", G);
      IRBuilder<> builder(entry);
      ValueToValueMapTy map;
      unsigned k = 0;
      Argument *stateArg = takesState ? G->getArg(k++) : nullptr;
      for (Value *r : roots) {
        Argument *a = G->getArg(k++);
        if (r->hasName())
          a->setName(r->getName());
        map[r] = a;
      }
      for (Instruction *I : order) {
        Instruction *copy = I->clone();
        copy->setName(I->getName());
        builder.Insert(copy);
        map[I] = copy;
        RemapInstruction(copy, map, RF_IgnoreMissingLocals | RF_NoModuleLevelChanges);
      }
      SmallVector<Value *> mapped;
      for (Value *v : values)
        if (isa<Constant>(v))
          mapped.push_back(v);
        else if (Value *m = map.lookup(v))
          mapped.push_back(m);
        else
          mapped.push_back(v);
      Value *ret = finish(builder, stateArg, mapped);
      if (ret)
        builder.CreateRet(ret);
      else
        builder.CreateRetVoid();
      return std::make_pair(G, SmallVector<Value *>(roots.begin(), roots.end()));
    };

    for (BasicBlock &B : F) {
      std::string block = B.hasName() ? B.getName().str() : ("bb" + std::to_string(number));
      // Rows of stores to the state.
      SmallVector<SmallVector<StoreInst *>> rows(1);
      for (Instruction &I : B) {
        if (isWriteback(&I))
          rows.back().push_back(cast<StoreInst>(&I));
        else if (!moved.contains(&I) && !isa<GetElementPtrInst>(I))
          rows.emplace_back();
      }
      unsigned n = 0;
      for (auto &row : rows) {
        SmallVector<StoreInst *> stores;
        DenseSet<int64_t> offsets;
        bool twice = false;
        for (StoreInst *store : row) {
          // The stores move to the last of the row: none may store the same register.
          twice |= !offsets.insert(*stateOffset(store->getPointerOperand(), state, DL)).second;
          auto *value = dyn_cast<Instruction>(store->getValueOperand());
          if (value && moved.contains(value))
            stores.push_back(store);
        }
        if (stores.empty() || twice)
          continue;
        SmallVector<Value *> values;
        SmallVector<int64_t> where;
        for (StoreInst *store : stores) {
          values.push_back(store->getValueOperand());
          where.push_back(*stateOffset(store->getPointerOperand(), state, DL));
        }
        auto [G, roots] = outline(("regs_" + block + "_" + std::to_string(n++)), Type::getVoidTy(M.getContext()), true, values,
                                  [&](IRBuilder<> &b, Argument *s, ArrayRef<Value *> mapped) -> Value * {
                                    for (size_t i = 0; i < mapped.size(); ++i) {
                                      Value *p = b.CreateConstGEP1_64(b.getInt8Ty(), s, where[i]);
                                      b.CreateStore(mapped[i], p);
                                    }
                                    return nullptr;
                                  });
        SmallVector<Value *> args{state};
        args.append(roots.begin(), roots.end());
        CallInst::Create(G, args, "", stores.back()->getIterator());
        for (StoreInst *store : stores)
          store->eraseFromParent();
        changed = true;
      }
      // The condition of the branch.
      auto *br = dyn_cast<CondBrInst>(B.getTerminator());
      if (br) {
        auto *condition = dyn_cast<Instruction>(br->getCondition());
        if (condition && moved.contains(condition)) {
          SmallVector<Instruction *> order;
          SetVector<Value *> roots;
          Value *values[] = {condition};
          slice(values, order, roots);
          if (order.size() > MinCondition) {
            auto [G, args] = outline(("check_" + block), Type::getInt1Ty(M.getContext()), false, values,
                                     [&](IRBuilder<> &, Argument *, ArrayRef<Value *> mapped) { return mapped[0]; });
            auto *call = CallInst::Create(G, args, "", br->getIterator());
            br->setCondition(call);
            changed = true;
          }
        }
      }
      ++number;
    }
    // What was moved is dead now, or still used by a sink that was not moved (a short condition).
    for (bool again = true; again;) {
      again = false;
      for (Instruction &I : make_early_inc_range(instructions(F)))
        if (moved.contains(&I) && I.use_empty()) {
          moved.erase(&I);
          I.eraseFromParent();
          again = true;
        }
    }
    return changed;
  }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "deobf-sinks", BUILT_FROM, [](PassBuilder &PB) {
            PB.registerPipelineParsingCallback([](StringRef name, ModulePassManager &MPM, ArrayRef<PassBuilder::PipelineElement>) {
              if (name != "deobf-sinks")
                return false;
              MPM.addPass(Sinks());
              return true;
            });
          }};
}
