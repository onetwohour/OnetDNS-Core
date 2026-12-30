//! Counts what the tests of every module allocate.

#[global_allocator]
static ALLOCATOR: onetdns_core::test_alloc::Counting = onetdns_core::test_alloc::Counting;
