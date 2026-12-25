// Background threads per title: queue 0 for sessions, 1 for QoS, 2 for the router.
// They are title threads, so title event handles work and the kernel ends them
// together with the title.
#include "bridge.h"

enum { kQueues = 3, kJobs = 24, kJobData = 3072 };

struct Job {
  JobFn fn;
  __declspec(align(16)) u8 data[kJobData];
};
struct Queue {
  Lock lock;
  XB_KEVENT wake;
  int head, count;
  Job jobs[kJobs];
};

static Queue s_queues[kQueues];
static volatile LONG s_started;

void workersReset() {
  for (int i = 0; i < kQueues; ++i) {
    s_queues[i].lock.init();
    KeInitializeEvent(&s_queues[i].wake, 1, 0);
    s_queues[i].head = s_queues[i].count = 0;
  }
  s_started = 0;
}

static DWORD WINAPI workerMain(void* param) {
  const int index = (int)param;
  Queue& q = s_queues[index];
  static Job current[kQueues];
  DWORD nextTick = 0;
  if (index == 0) titleOnline();
  for (;;) {
    bool have = false;
    {
      Guard guard(q.lock);
      if (q.count) {
        current[index] = q.jobs[q.head];
        q.head = (q.head + 1) % kJobs;
        --q.count;
        have = true;
      }
    }
    if (have) {
      current[index].fn(current[index].data);
      continue;
    }
    if (index != 1 && (LONG)(GetTickCount() - nextTick) >= 0) {
      if (index == 0) {
        titleOnline();
        sessionsTick();
      } else {
        upnpTick();
      }
      nextTick = GetTickCount() + 1000;
    }
    LARGE_INTEGER timeout;
    timeout.QuadPart = -5000000;  // 500 ms
    KeWaitForSingleObject(&q.wake, 0, 0, 0, &timeout);
  }
}

void workersEnsure() {
  if (KeGetCurrentProcessType() != 1 || InterlockedExchange(&s_started, 1)) return;
  for (int i = 0; i < kQueues; ++i) {
    HANDLE thread = CreateThread(0, 64 * 1024, workerMain, (void*)i, CREATE_SUSPENDED, 0);
    if (!thread) {
      logf("Could not start worker %d, error %u", i, GetLastError());
      continue;
    }
    XSetThreadProcessor(thread, 4 + (i & 1));
    ResumeThread(thread);
    CloseHandle(thread);
  }
  menuEnsure();
}

bool workerPost(int queue, JobFn fn, const void* data, int size) {
  Queue& q = s_queues[queue];
  if (size > kJobData) return false;
  {
    Guard guard(q.lock);
    if (q.count == kJobs) return false;
    Job& job = q.jobs[(q.head + q.count) % kJobs];
    job.fn = fn;
    memcpy(job.data, data, size);
    ++q.count;
  }
  KeSetEvent(&q.wake, 0, 0);
  return true;
}
