# Work that grew with the square of the input passed every test

Date: 2027-01-01

## What happened
A review that read every module found several places where a client could
make the gateway do far more work than it sent: query parameters compared
pair by pair, a full table of object-access records scanned for each new
entry, held plugin data copied again for every chunk, network bans found by
scanning them all. The fix for one shared-state defect then added the same
mistake: comparing each local ban with each ban in Redis, on every resync.
All were released fixed in v0.2.1.

## Why nothing stopped it
The tests checked answers, not the work done to reach them, with inputs of a
few entries. Timing tests would not have held on shared CI machines. Review
followed what a change did, not how its cost grew with the input.

## What we do now
- The rule is in [AGENTS.md](../../../AGENTS.md): work stays linear, tables
  stay bounded, and a test counts work (bytes copied, comparisons, entries
  visited), not time.
- `wafi_common::work` counts work in tests and fails a path whose work grows
  faster than its input. It covers layer 4, WebSocket, chunked bodies, SSE
  and the response scanner; HTTP/2, HTTP/3, gRPC and the proxy's body
  buffering have no such test yet.
- A security fix is reviewed for the cost of what it adds, before release.
