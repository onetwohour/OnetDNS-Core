use std::alloc::System;

use onetdns_core::test_alloc::Counting;

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);
