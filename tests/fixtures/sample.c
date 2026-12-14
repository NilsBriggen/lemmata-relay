/* Fixture for symbolication tests. Rebuild with tests/fixtures/build.sh */
__attribute__((noinline)) int relay_inner_fn(int x) { return x * 3 + 1; }
__attribute__((noinline)) int relay_outer_fn(int x) { return relay_inner_fn(x) + relay_inner_fn(x + 1); }
