/* The limit of a question to Bitwuzla, in processor time of the thread that asks. Triton gives Bitwuzla a callback that
   says when to stop, which goes by the clock on the wall; termination.py has this library take the place of the function that
   it calls for that. */
#include <stdint.h>
#include <time.h>

const char solver_built_from[] = BUILT_FROM; /* for plugin.py */

static void (*set_callback)(void *, int32_t (*)(void *), void *);
static _Thread_local int64_t end;
static int taken;

static int64_t now(void) {
  struct timespec t;
  clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
  return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static int32_t is_over(void *state) { return now() > end; }

void bitwuzla_set_termination_callback(void *solver, int32_t (*callback)(void *), void *state) {
  taken = 1;
  set_callback(solver, is_over, state);
}

void solver_use(void *function) { set_callback = function; }
void solver_limit(int64_t ms) { end = now() + ms * 1000000; }
int solver_taken(void) { return taken; }
