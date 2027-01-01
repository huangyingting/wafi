# A limit could be reset by a flood of new keys on many-core machines

Date: 2027-01-01

## What happened
A new test of the rate-limit tables, which floods a table and expects the
limited key to stay, passed, then failed 8 runs in 400. The tables are split
into eight shards per core; with a small configured size a shard held only a
few keys, and a new key landing beside the limited one evicted it, however
busy it was. The limit was then reset.

## Why nothing stopped it
The test ran once before the change landed. Its outcome depends on the
random hash seed and on the number of cores, so one pass said little.

## What we do now
Each counter table holds at least 65,536 keys (`[limits] counter_keys`),
which keeps every shard large. A test whose result depends on hashing,
timing or the machine's size is run many times, on a many-core machine,
before it is trusted; nothing checks this automatically yet.
