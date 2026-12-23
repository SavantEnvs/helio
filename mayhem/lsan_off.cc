// Leak detection off at build time (ASan/UBSan stay active).
extern "C" int __lsan_is_turned_off() { return 1; }
