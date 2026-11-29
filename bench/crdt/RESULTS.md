# CRDT benchmark results

Loro 1.19, Automerge 0.12, Yrs 0.28 on an Apple M2 Max, release build. Every edit is its own
transaction/commit. Reproduce with `./fetch-traces && cargo run --release -- traces/*.json.gz`.


## automerge-paper (259778 transactions, 259778 edits, 102 KB final)

| | Loro | Automerge | Yrs |
|---|---|---|---|
| Replay trace (type every edit) | 195.1 ms | 2778.4 ms | 3689.6 ms |
| Memory of the document | 2007 KB | 36457 KB | 2200 KB |
| Save snapshot | 3.1 ms | 8.4 ms | 627 µs |
| Snapshot size (full history) | 224 KB | 126 KB | 156 KB |
| Load snapshot + get text | 255 µs | 286.9 ms | 3.3 ms |
| Snapshot size (no history) | 62 KB | n/a | n/a |
| Load no-history snapshot + get text | 165 µs | n/a | n/a |
| Load small note (2% of trace) | 17 µs | 5.1 ms | 79 µs |
| Live sync, 50-edit batches (total) | 242.4 ms | 68204.4 ms | 5626.5 ms |
| Live sync bytes sent | 734 KB | 25520 KB | 15519 KB |
| Merge after offline divergence | 38.7 ms | 836.4 ms | 8.7 ms |

## seph-blog1 (137154 transactions, 137993 edits, 55 KB final)

| | Loro | Automerge | Yrs |
|---|---|---|---|
| Replay trace (type every edit) | 98.4 ms | 2704.6 ms | 2922.3 ms |
| Memory of the document | 2873 KB | 27183 KB | 2792 KB |
| Save snapshot | 4.3 ms | 7.6 ms | 767 µs |
| Snapshot size (full history) | 320 KB | 215 KB | 132 KB |
| Load snapshot + get text | 209 µs | 208.4 ms | 4.6 ms |
| Snapshot size (no history) | 51 KB | n/a | n/a |
| Load no-history snapshot + get text | 102 µs | n/a | n/a |
| Load small note (2% of trace) | 21 µs | 3.8 ms | 58 µs |
| Live sync, 50-edit batches (total) | 134.0 ms | 34618.8 ms | 4736.8 ms |
| Live sync bytes sent | 602 KB | 13485 KB | 10149 KB |
| Merge after offline divergence | 27.4 ms | 595.2 ms | 10.5 ms |

## Moving list items (tabs): 100 items, 10000 moves

| | Native move | Time | Snapshot | Concurrent move of one item |
|---|---|---|---|---|
| Loro | yes | 9.5 ms | 43 KB | 100 items afterwards ✓ |
| Automerge | no (delete + insert) | 301.0 ms | 52 KB | 101 items afterwards (duplicated) |
| Yrs | no (delete + insert) | 710.4 ms | 35 KB | 101 items afterwards (duplicated) |
