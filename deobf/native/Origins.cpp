// An LLVM pass for deobf origins: where the condition of each presumed branch comes from.
//
// For each branch to a block that calls @presumption_failed(LEADER), it follows the condition
// back through every value it is computed from, through stores and loads (with MemorySSA and
// alias analysis) and through phis, to what the function did not compute itself:
//
//   reg OFF                         the register at offset OFF of the state, at the entry
//   stack OFF                       memory at rsp+OFF at the entry (OFF < 0: below rsp, the
//                                   frame before the function wrote it)
//   global ADDR                     memory at a constant address at the entry
//   mem                             memory at the entry through a pointer; what the pointer
//                                   comes from follows, each with a * in front
//   reg OFF after NAME@BLOCK        what a call changed: a register, or memory (stack OFF, ...)
//   result NAME@BLOCK               what a call that the function cannot see into returned
//
// A load may read what more than one store wrote, or what was there before them: all of these
// count. What a branch decides about which value a phi takes does not count, only the values.
//
// Usage: opt -load-pass-plugin=origins.so -passes=deobf-origins -deobf-origins-rsp=OFF
//            -deobf-origins-out=FILE -disable-output
// FILE gets one line per presumed branch: LEADER, a tab, and the origins separated by tabs.

#include <optional>
#include <set>
#include <string>

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/Analysis/AliasAnalysis.h"
#include "llvm/Analysis/MemoryLocation.h"
#include "llvm/Analysis/MemorySSA.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Plugins/PassPlugin.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/raw_ostream.h"

using namespace llvm;

static cl::opt<int64_t> RspOffset("deobf-origins-rsp", cl::desc("offset of rsp in the state"), cl::init(-1));
static cl::opt<std::string> OutFile("deobf-origins-out", cl::desc("where to write the origins"), cl::init("-"));

namespace {

std::string hex(int64_t value) {
  std::string out;
  raw_string_ostream s(out);
  if (value < 0)
    s << "-0x" << utohexstr(uint64_t(-value));
  else
    s << "0x" << utohexstr(uint64_t(value));
  return out;
}

class Tracer {
public:
  Tracer(Function &F, MemorySSA &MSSA, AAResults &AA) : F(F), MSSA(MSSA), AA(AA), DL(F.getDataLayout()) {
    state = F.getArg(0);
    ram = F.getParent()->getNamedGlobal("ram");
  }

  std::set<std::string> trace(Value *condition) {
    origins.clear();
    seenValues.clear();
    seenMemory.clear();
    work.push_back({condition, ""});
    while (!work.empty()) {
      auto [V, prefix] = work.pop_back_val();
      value(V, prefix);
    }
    return origins;
  }

private:
  Function &F;
  MemorySSA &MSSA;
  AAResults &AA;
  const DataLayout &DL;
  Argument *state;
  GlobalVariable *ram;
  std::set<std::string> origins;
  std::set<std::pair<Value *, bool>> seenValues;
  std::set<std::tuple<MemoryAccess *, Value *, uint64_t, bool>> seenMemory;
  SmallVector<std::pair<Value *, std::string>> work;
  DenseMap<Value *, std::optional<int64_t>> stackMemo;

  void add(const std::string &prefix, const std::string &what) { origins.insert(prefix + what); }

  static std::string where(const Instruction *I) {
    std::string name = "?";
    if (const auto *call = dyn_cast<CallBase>(I))
      if (const Function *callee = call->getCalledFunction())
        name = callee->getName().str();
    const BasicBlock *B = I->getParent();
    return name + "@" + (B->hasName() ? B->getName().str() : std::string("?"));
  }

  // The offset from rsp at the entry, if V is that rsp plus a constant.
  std::optional<int64_t> stackOffset(Value *V, unsigned depth = 0) {
    if (auto it = stackMemo.find(V); it != stackMemo.end())
      return it->second;
    std::optional<int64_t> out;
    stackMemo[V] = std::nullopt;  // while it is looked at
    if (depth < 64) {
      if (auto *L = dyn_cast<LoadInst>(V)) {
        auto off = stateOffset(L->getPointerOperand());
        if (off && *off == RspOffset && MSSA.isLiveOnEntryDef(MSSA.getWalker()->getClobberingMemoryAccess(L)))
          out = 0;
      } else if (auto *B = dyn_cast<BinaryOperator>(V)) {
        auto *C = dyn_cast<ConstantInt>(B->getOperand(1));
        if (C && (B->getOpcode() == Instruction::Add || B->getOpcode() == Instruction::Sub || B->getOpcode() == Instruction::Or)) {
          if (auto base = stackOffset(B->getOperand(0), depth + 1)) {
            int64_t c = C->getSExtValue();
            if (B->getOpcode() == Instruction::Sub)
              out = *base - c;
            else if (B->getOpcode() == Instruction::Add || cast<PossiblyDisjointInst>(B)->isDisjoint())
              out = *base + c;
          }
        }
      } else if (auto *P = dyn_cast<PHINode>(V)) {
        std::optional<int64_t> same;
        bool ok = P->getNumIncomingValues() > 0;
        for (Value *in : P->incoming_values()) {
          auto o = in == P ? same : stackOffset(in, depth + 1);
          if (!o || (same && *same != *o)) {
            ok = false;
            break;
          }
          same = o;
        }
        if (ok)
          out = same;
      }
    }
    stackMemo[V] = out;
    return out;
  }

  std::optional<int64_t> stateOffset(const Value *pointer) {
    if (pointer == state)
      return 0;
    if (const auto *gep = dyn_cast<GEPOperator>(pointer)) {
      APInt offset(64, 0);
      if (gep->getPointerOperand() == state && gep->accumulateConstantOffset(DL, offset))
        return offset.getSExtValue();
    }
    return std::nullopt;
  }

  // What memory a pointer stands for at the entry, and the address to follow if it is a pointer.
  std::string describe(Value *pointer, Value *&address) {
    address = nullptr;
    if (auto off = stateOffset(pointer))
      return "reg " + hex(*off);
    APInt offset(64, 0);
    Value *base = pointer->stripAndAccumulateConstantOffsets(DL, offset, true);
    int64_t constant = offset.getSExtValue();
    if (base == ram)
      return "global " + hex(constant);
    auto *gep = dyn_cast<GEPOperator>(base);
    if (gep && gep->getPointerOperand() == ram && gep->getNumIndices() == 1) {
      Value *index = gep->getOperand(1);
      if (auto off = stackOffset(index))
        return "stack " + hex(*off + constant);
      address = index;
      return "mem";
    }
    address = pointer;
    return "mem";
  }

  void value(Value *V, const std::string &prefix) {
    bool pointer = !prefix.empty();
    if (!seenValues.insert({V, pointer}).second)
      return;
    if (isa<Constant>(V) || isa<Argument>(V) || isa<BasicBlock>(V))
      return;
    auto *I = dyn_cast<Instruction>(V);
    if (!I)
      return;
    if (auto *L = dyn_cast<LoadInst>(I)) {
      auto *access = MSSA.getMemoryAccess(L);
      memory(access ? access->getDefiningAccess() : MSSA.getLiveOnEntryDef(), L->getPointerOperand(),
             DL.getTypeStoreSize(L->getType()), prefix);
      return;
    }
    if (auto *call = dyn_cast<CallBase>(I)) {
      if (call->doesNotAccessMemory() || isa<IntrinsicInst>(call)) {
        for (Value *arg : call->args())
          work.push_back({arg, prefix});
        return;
      }
      if (!call->getType()->isVoidTy())
        add(prefix, "result " + where(call));
      return;
    }
    for (Value *op : I->operands())
      work.push_back({op, prefix});
  }

  // What a load of size bytes at pointer reads, from the memory state access onwards up.
  void memory(MemoryAccess *start, Value *pointer, uint64_t size, const std::string &prefix) {
    MemoryLocation location(pointer, LocationSize::precise(size));
    SmallVector<MemoryAccess *> todo{start};
    while (!todo.empty()) {
      MemoryAccess *A = todo.pop_back_val();
      if (!seenMemory.insert({A, pointer, size, !prefix.empty()}).second)
        continue;
      if (MSSA.isLiveOnEntryDef(A)) {
        Value *address;
        std::string what = describe(pointer, address);
        add(prefix, what);
        if (address)
          work.push_back({address, "*"});
        continue;
      }
      if (auto *phi = dyn_cast<MemoryPhi>(A)) {
        for (auto &in : phi->incoming_values())
          todo.push_back(cast<MemoryAccess>(in));
        continue;
      }
      auto *def = cast<MemoryDef>(A);
      Instruction *I = def->getMemoryInst();
      MemoryAccess *up = def->getDefiningAccess();
      if (auto *S = dyn_cast<StoreInst>(I)) {
        AliasResult r = AA.alias(MemoryLocation::get(S), location);
        if (r == AliasResult::NoAlias) {
          todo.push_back(up);
          continue;
        }
        work.push_back({S->getValueOperand(), prefix});
        bool covers = r == AliasResult::MustAlias && DL.getTypeStoreSize(S->getValueOperand()->getType()) >= size;
        if (!covers)
          todo.push_back(up);
        continue;
      }
      if (auto *call = dyn_cast<CallBase>(I)) {
        if (!isModSet(AA.getModRefInfo(call, location))) {
          todo.push_back(up);
          continue;
        }
        if (auto *set = dyn_cast<MemSetInst>(call)) {
          work.push_back({set->getValue(), prefix});
          work.push_back({set->getLength(), prefix});
          todo.push_back(up);
          continue;
        }
        if (auto *copy = dyn_cast<MemTransferInst>(call)) {
          // All of the source, as where in it the load reads is not followed.
          uint64_t length = 0;
          if (auto *C = dyn_cast<ConstantInt>(copy->getLength()))
            length = C->getZExtValue();
          memory(up, copy->getSource(), length ? length : size, prefix);
          todo.push_back(up);
          continue;
        }
        Value *address;
        std::string what = describe(pointer, address);
        add(prefix, what + " after " + where(call));
        // The call may also have left it as it was.
        todo.push_back(up);
        continue;
      }
      todo.push_back(up);
    }
  }
};

struct Origins : PassInfoMixin<Origins> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &MAM) {
    auto &FAM = MAM.getResult<FunctionAnalysisManagerModuleProxy>(M).getManager();
    std::error_code error;
    raw_fd_ostream out(OutFile, error);
    if (error) {
      errs() << "deobf-origins: " << error.message() << "\n";
      return PreservedAnalyses::all();
    }
    for (Function &F : M) {
      if (F.isDeclaration() || !F.getName().starts_with("sub_") || F.arg_size() != 1)
        continue;
      auto &MSSA = FAM.getResult<MemorySSAAnalysis>(F).getMSSA();
      auto &AA = FAM.getResult<AAManager>(F);
      Tracer tracer(F, MSSA, AA);
      for (BasicBlock &B : F) {
        auto *br = dyn_cast<CondBrInst>(B.getTerminator());
        if (!br)
          continue;
        for (unsigned i = 0; i < br->getNumSuccessors(); i++) {
          BasicBlock *side = br->getSuccessor(i);
          auto *call = dyn_cast<CallInst>(side->getFirstNonPHIIt());
          if (!call || !call->getCalledFunction() || call->getCalledFunction()->getName() != "presumption_failed")
            continue;
          auto *leader = dyn_cast<ConstantInt>(call->getArgOperand(0));
          out << (leader ? hex(leader->getSExtValue()) : std::string("?"));
          for (const std::string &origin : tracer.trace(br->getCondition()))
            out << "\t" << origin;
          out << "\n";
        }
      }
    }
    return PreservedAnalyses::all();
  }
};

}  // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "deobf-origins", BUILT_FROM, [](PassBuilder &PB) {
            PB.registerPipelineParsingCallback([](StringRef name, ModulePassManager &MPM, ArrayRef<PassBuilder::PipelineElement>) {
              if (name != "deobf-origins")
                return false;
              MPM.addPass(Origins());
              return true;
            });
          }};
}
