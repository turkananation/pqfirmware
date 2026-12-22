// Freestanding entry point for the host-sim firmware ELF.
//
// Linked with linker/host_sim.ld and -nostdlib. Calls the application, then
// exits through the host kernel with the application's pass code (0 on
// success, the pqfw Error value otherwise). The image is a link-time and
// static-analysis artifact; it is not a product runtime.

extern "C" int pqfw_app_main();

extern "C" void _start() {
#if defined(__x86_64__)
  // At process entry rsp is 16-byte aligned, but compiled function bodies
  // assume the callee-entry convention (8 mod 16, as if reached by a call).
  // Realign so callee frames may use aligned SSE stores.
  __asm__ volatile("andq $-16, %%rsp" : : : "memory");
#endif
  const int code = pqfw_app_main();
#if defined(__x86_64__)
  __asm__ volatile("syscall" : : "a"(60), "D"(code) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
  {
    register long x8 __asm__("x8") = 93;
    register long x0 __asm__("x0") = code;
    __asm__ volatile("svc #0" : : "r"(x8), "r"(x0) : "memory");
  }
#elif defined(__s390x__)
  {
    register long r1 __asm__("r1") = 1;  // __NR_exit on s390x
    register long r2 __asm__("r2") = code;
    __asm__ volatile("svc 0" : : "r"(r1), "r"(r2) : "memory");
  }
#else
  (void)code;
#endif
  for (;;) {
  }
}
