// Freestanding entry point for the host-sim firmware ELF.
//
// Linked with linker/host_sim.ld and -nostdlib. Calls the application, then
// exits through the host kernel (the image is a link-time and static-analysis
// artifact; it is not a product runtime).

extern "C" void pqfw_app_main();

extern "C" void _start() {
#if defined(__x86_64__)
  // At process entry rsp is 16-byte aligned, but compiled function bodies
  // assume the callee-entry convention (8 mod 16, as if reached by a call).
  // Realign so callee frames may use aligned SSE stores.
  __asm__ volatile("andq $-16, %%rsp" : : : "memory");
#endif
  pqfw_app_main();
#if defined(__x86_64__)
  __asm__ volatile("syscall" : : "a"(60), "D"(0) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
  {
    register long x8 __asm__("x8") = 93;
    register long x0 __asm__("x0") = 0;
    __asm__ volatile("svc #0" : : "r"(x8), "r"(x0) : "memory");
  }
#endif
  for (;;) {
  }
}
