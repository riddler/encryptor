### Added

- `Encryptor.Provider.GcpKms` takes a new `unwrap_cache:` option naming a running `Encryptor.Provider.GcpKms.UnwrapCache`, a bounded, per-node cache of unwrapped scope keys the host starts ahead of the vault with a required `max_age:` (seconds) and `max_entries:`, so a second resolution of one scope key version inside `max_age` makes no Cloud KMS `Decrypt`; with the option absent the provider behaves exactly as before.
- A cached scope key is resident in node memory for up to `max_age` plus the sweep interval, and an entry is deleted, not overwritten, so a crash dump can contain it: a host that sets `unwrap_cache:` keeps crash dumps off or off retained storage.
- `Encryptor.Provider.GcpKms.UnwrapCache.clear/2` deletes one scope's entries, or all, on this node, and `clear_cluster/3` does so on every listed node and names the nodes it did not reach; neither is gated by the library, the host decides who may call them, and each answers a count or a node list only.
- With the option set and the cache process not running, resolution calls `Decrypt` as before and stores nothing; a failed `Decrypt` is never cached.
- The telemetry events `[:encryptor, :unwrap_cache, :hit | :missed | :bypassed | :evicted | :cleared]` join `Encryptor.Telemetry.events/0`; they carry the cache's name and never a scope reference, key id, selector, version or key material.
