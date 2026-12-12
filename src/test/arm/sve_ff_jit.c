/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"
#include "../util_internal.h"

#include <sys/auxv.h>

/* Test that rr deals with SVE first-fault loads (see sve_ff.c) in code
   that is generated at runtime, for all the usual ways to manage
   memory for such code. */

#define RR_HWCAP_SVE (1UL << 22)

/* Position independent code. Returns the number of elements loaded from x0.
   This is in a data section so that it is really only the copies that
   we make that are executable code. */
extern char ff_code_start[];
extern char ff_code_end[];
extern char nf_code_start[];
extern char nf_code_end[];
extern char const_code_start[];
extern char const_code_end[];
__asm__(".arch_extension sve\n"
        ".pushsection .data\n"
        ".balign 4\n"
        ".global ff_code_start, ff_code_end\n"
        "ff_code_start:\n"
        "ptrue p0.b\n"
        "setffr\n"
        "ldff1b z0.b, p0/z, [x0]\n"
        "rdffr p1.b\n"
        "cntp x0, p0, p1.b\n"
        "ret\n"
        "ff_code_end:\n"
        ".global nf_code_start, nf_code_end\n"
        "nf_code_start:\n"
        "ptrue p0.b\n"
        "setffr\n"
        "nop\n"
        "ldnf1b z0.b, p0/z, [x0]\n"
        "rdffr p1.b\n"
        "cntp x0, p0, p1.b\n"
        "add x0, x0, #1000\n"
        "ret\n"
        "nf_code_end:\n"
        ".global const_code_start, const_code_end\n"
        "const_code_start:\n"
        "mov x0, #77\n"
        "ret\n"
        "const_code_end:\n"
        ".popsection\n");

typedef long (*code_fn)(const char* addr);

static size_t ps;
static size_t vl;
static char* hole;
static char* lazy;
static size_t lazy_pages;
static volatile int sink;

uint64_t get_vl(void);
__asm__(".text\n.global get_vl\nget_vl:\nrdvl x0, #1\nret\n");

enum { FF, NF, CONST };

static size_t emit(char* write_addr, char* exec_addr, int which) {
  char* start = which == FF ? ff_code_start
                            : which == NF ? nf_code_start : const_code_start;
  char* end =
      which == FF ? ff_code_end : which == NF ? nf_code_end : const_code_end;
  memcpy(write_addr, start, end - start);
  __builtin___clear_cache(exec_addr, exec_addr + (end - start));
  return end - start;
}

static void run(const char* name, char* exec_addr, int which) {
  code_fn fn = (code_fn)exec_addr;
  long ret;
  long i;
  long bias = which == NF ? 1000 : 0;

  if (which == CONST) {
    test_assert(fn(NULL) == 77);
    return;
  }
  /* Run into unmapped memory */
  ret = fn(hole - 5);
  if (ret != bias + 5) {
    atomic_printf("%s: got %ld loading up to the hole\n", name, ret);
    test_assert(0);
  }
  /* Run into mapped memory that was never touched. A fresh page each time. */
  test_assert(lazy_pages > 2);
  lazy_pages -= 2;
  lazy[(lazy_pages - 1) * ps] = 1;
  ret = fn(lazy + lazy_pages * ps - 3);
  atomic_printf("%s: %ld\n", name, ret);
  test_assert(ret >= bias + 3 && ret <= bias + (long)vl);
  if (running_under_rr()) {
    test_assert(ret == bias + (long)vl);
  }
  for (i = 0; i < ret; ++i) {
    sink = sink + 1;
  }
}

/* The same page is writable and executable. */
static void test_rwx(void) {
  char* p = mmap(NULL, 4 * ps, PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int i;
  volatile long* data;
  test_assert(p != MAP_FAILED);
  for (i = 0; i < 3; ++i) {
    emit(p, p, FF);
    run("rwx ff", p, FF);
    /* Replace the code */
    emit(p, p, NF);
    run("rwx nf", p, NF);
    emit(p, p, CONST);
    run("rwx const", p, CONST);
    /* More code in the same page while the existing code stays */
    emit(p + 256 + i * 64, p + 256 + i * 64, FF);
    run("rwx ff 2", p + 256 + i * 64, FF);
    /* Code crossing a page boundary */
    emit(p + ps - 8, p + ps - 8, NF);
    run("rwx nf crossing", p + ps - 8, NF);
    emit(p + 2 * ps - 12, p + 2 * ps - 12, FF);
    run("rwx ff crossing", p + 2 * ps - 12, FF);
  }
  /* Data in the same page as code that keeps running. */
  emit(p + 3 * ps, p + 3 * ps, FF);
  data = (volatile long*)(p + 3 * ps + 2048);
  for (i = 0; i < 20; ++i) {
    *data = *data + i;
    run("rwx data", p + 3 * ps, FF);
  }
  test_assert(*data == 190);
  /* Code that is written by the kernel */
  {
    int fds[2];
    test_assert(0 == pipe(fds));
    test_assert((ssize_t)(nf_code_end - nf_code_start) ==
                write(fds[1], nf_code_start, nf_code_end - nf_code_start));
    test_assert((ssize_t)(nf_code_end - nf_code_start) ==
                read(fds[0], p + 3 * ps, nf_code_end - nf_code_start));
    __builtin___clear_cache(p + 3 * ps, p + 3 * ps + 64);
    run("rwx read", p + 3 * ps, NF);
    close(fds[0]);
    close(fds[1]);
  }
  test_assert(0 == munmap(p, 4 * ps));
}

/* The code is written, then made executable. */
static void test_mprotect(void) {
  char* p =
      mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
           -1, 0);
  int i;
  test_assert(p != MAP_FAILED);
  for (i = 0; i < 3; ++i) {
    emit(p + i * 128, p + i * 128, i & 1 ? NF : FF);
    test_assert(0 == mprotect(p, 2 * ps, PROT_READ | PROT_EXEC));
    run("mprotect", p + i * 128, i & 1 ? NF : FF);
    test_assert(0 == mprotect(p, 2 * ps, PROT_READ | PROT_WRITE));
  }
  /* Going through RWX */
  test_assert(0 == mprotect(p, 2 * ps, PROT_READ | PROT_WRITE | PROT_EXEC));
  emit(p + ps, p + ps, FF);
  test_assert(0 == mprotect(p, 2 * ps, PROT_READ | PROT_EXEC));
  run("mprotect rwx", p + ps, FF);
  run("mprotect rwx", p + 128, NF);
  test_assert(0 == munmap(p, 2 * ps));
}

/* The same memory is mapped twice, writable and executable. */
static void test_dual(int fd, const char* name) {
  char* w;
  char* x;
  char* x2;
  int i;
  volatile long* data;
  test_assert(fd >= 0);
  test_assert(0 == ftruncate(fd, 4 * ps));
  x = mmap(NULL, 4 * ps, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
  test_assert(x != MAP_FAILED);
  w = mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, ps);
  test_assert(w != MAP_FAILED);
  for (i = 0; i < 3; ++i) {
    emit(w + 16, x + ps + 16, FF);
    run(name, x + ps + 16, FF);
    emit(w + 16, x + ps + 16, NF);
    run(name, x + ps + 16, NF);
    emit(w + 512 + i * 64, x + ps + 512 + i * 64, FF);
    run(name, x + ps + 512 + i * 64, FF);
    run(name, x + ps + 16, NF);
    emit(w + ps - 8, x + 2 * ps - 8, i & 1 ? NF : FF);
    run(name, x + 2 * ps - 8, i & 1 ? NF : FF);
  }
  /* Data next to the code */
  data = (volatile long*)(w + 2048);
  for (i = 0; i < 10; ++i) {
    *data = *data + i;
    run(name, x + ps + 16, NF);
  }
  test_assert(*(volatile long*)(x + ps + 2048) == 45);
  /* The writable mapping goes away and comes back somewhere else */
  test_assert(0 == munmap(w, 2 * ps));
  run(name, x + ps + 16, NF);
  w = mmap(NULL, 4 * ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  test_assert(w != MAP_FAILED);
  run(name, x + ps + 16, NF);
  emit(w + ps + 16, x + ps + 16, FF);
  run(name, x + ps + 16, FF);
  /* A second executable mapping */
  x2 = mmap(NULL, ps, PROT_READ | PROT_EXEC, MAP_SHARED, fd, ps);
  test_assert(x2 != MAP_FAILED);
  run(name, x2 + 16, FF);
  emit(w + ps + 16, x2 + 16, NF);
  __builtin___clear_cache(x + ps + 16, x + ps + 64);
  run(name, x2 + 16, NF);
  run(name, x + ps + 16, NF);
  /* Move the executable mapping */
  x = mremap(x, 4 * ps, 4 * ps, MREMAP_MAYMOVE | MREMAP_FIXED,
             x + 64 * ps);
  test_assert(x != MAP_FAILED);
  run(name, x + ps + 16, NF);
  emit(w + ps + 16, x + ps + 16, FF);
  __builtin___clear_cache(x2 + 16, x2 + 64);
  run(name, x + ps + 16, FF);
  run(name, x2 + 16, FF);
  test_assert(0 == munmap(w, 4 * ps));
  test_assert(0 == munmap(x, 4 * ps));
  test_assert(0 == munmap(x2, ps));
  close(fd);
}

static void* thread_fn(void* arg) {
  char* p = arg;
  int i;
  for (i = 0; i < 20; ++i) {
    emit(p + ps + (i & 3) * 64, p + ps + (i & 3) * 64, i & 1 ? NF : CONST);
    test_assert(((code_fn)(p + ps + (i & 3) * 64))(hole - 4) ==
                (i & 1 ? 1004 : 77));
    sched_yield();
  }
  return NULL;
}

/* One thread generates code while another runs code in the same page. */
static void test_threads(void) {
  char* p = mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  pthread_t thread;
  int i;
  test_assert(p != MAP_FAILED);
  emit(p + ps + 1024, p + ps + 1024, FF);
  pthread_create(&thread, NULL, thread_fn, p);
  for (i = 0; i < 20; ++i) {
    test_assert(((code_fn)(p + ps + 1024))(hole - 7) == 7);
    sched_yield();
  }
  pthread_join(thread, NULL);
  test_assert(0 == munmap(p, 2 * ps));
}

int main(void) {
  char* mem;
  pid_t child;
  int status;
  char path[] = "/dev/shm/rr-sve-ff-jit-XXXXXX";
  int fd;

  if (!(getauxval(AT_HWCAP) & RR_HWCAP_SVE)) {
    atomic_puts("SVE not supported, skipping test");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  ps = sysconf(_SC_PAGESIZE);
  vl = get_vl();

  mem = mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
             -1, 0);
  test_assert(mem != MAP_FAILED);
  memset(mem, 1, ps);
  hole = mem + ps;
  /* Not unmapped, so that nothing else gets mapped there later. */
  test_assert(0 == mprotect(hole, ps, PROT_NONE));
  lazy_pages = 1024;
  lazy = mmap(NULL, lazy_pages * ps, PROT_READ | PROT_WRITE,
              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(lazy != MAP_FAILED);
  /* Otherwise touching one page makes the next one present too. */
  madvise(lazy, lazy_pages * ps, MADV_NOHUGEPAGE);

  test_rwx();
  test_mprotect();
  test_dual(memfd_create("jit", 0), "memfd");
  fd = mkstemp(path);
  if (fd >= 0) {
    unlink(path);
    test_dual(fd, "shm");
  }
  test_threads();

  /* All of this state has to survive a fork. */
  {
    char* p = mmap(NULL, ps, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    test_assert(p != MAP_FAILED);
    emit(p, p, FF);
    run("before fork", p, FF);
    child = fork();
    if (!child) {
      run("child", p, FF);
      emit(p + 64, p + 64, NF);
      run("child", p + 64, NF);
      emit(p, p, NF);
      run("child", p, NF);
      _exit(0);
    }
    run("parent", p, FF);
    emit(p + 64, p + 64, FF);
    run("parent", p + 64, FF);
    test_assert(child == waitpid(child, &status, 0));
    test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
