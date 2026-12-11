# ADR-0012: The GCP KMS provider may keep a bounded, per-node cache of unwrapped scope keys, in a named process the host starts

Status: accepted (2026-12-10, encryptor 0.10.0)

## Context

`Encryptor.Provider.GcpKms` makes one Cloud KMS `Decrypt` per key row on
every resolution that needs a descriptor. `decryption_keys/2` unwraps every
live row and `encryption_key/2` the newest, both through the private
`unwrap/3`, one `Api.decrypt/4` each. The vault's materials cache sits in
front of the CMM, not in front of the provider, so it does not reduce that
count whatever `max_age` is set to; the function's own doc says so, citing
ADR-0007 Amendment A's A1. The count is measured: 500 encrypts on one warm
partition with the cache on made 500 provider calls
(`docs/measurements/260912-enc-anz-stated-bounds.md:107-123`). A host that
reads many encrypted values under one scope pays one network round trip per
value. All cites in this record were read at `0617911` unless another SHA is
given.

ADR-0007 Amendment A left that cost as its open question 1, "Should
`Encryptor.Provider.GcpKms` bound a cache of its own?"
(`docs/adr/0007-gcp-kms-wrap-provider.md:1032-1042`), and set what an answer
must settle: whether the provider should have one at all, what it would key
on, what it would hold and for how long, how it would interact with the
shred in decision 8 and with the version counters in decision 7, and what it
would be called. It added: "That is public surface and this amendment does
not name an option, a default, or a policy for it. It wants its own walk and
its own record." This is that record. ADR-0007's Note of 2026-09-26 confirms
the question was still open at the tag and on main ("The provider holds no
cache of its own"), and it still is: no `unwrap_cache` string exists in
`lib/`.

Four existing rules bound any answer:

- **A provider cache is bounded and its bound documented.** ADR-0002
  decision 2: "A provider that caches anyway must bound it and document the
  bound" (`docs/adr/0002-key-providers.md:130-136`). ADR-0001 Amendment A's
  consequence 2 points a material-source adapter that wants its round trips
  collapsed at exactly that rule (`docs/adr/0001-vault-layer.md:845-851`).
- **A provider gets a process only from the vault.** `lib/encryptor/provider.ex`,
  section "`child_spec/1` is the only way a provider gets a process"
  (`:36-41`): the process is added to the vault's supervisor, and it is "an
  implementation detail of the callback, never something the vault or the
  host talks to directly."
- **Telemetry is a closed, additive vocabulary with allow-listed metadata.**
  ADR-0006 decisions 3 and 4 (`docs/adr/0006-telemetry-and-observability.md:151-220`):
  adding a name, a measurement or a metadata key is additive, and no term
  reaches metadata that the record does not name. Decision 6 (`:244`) lists
  what is never emitted: key material, a selector, and any per-scope
  dimension.
- **This package ships no distribution.** ADR-0010 kept suspension per node
  in its view and left agreement to a store the host supplies; the comment it
  quotes from `lib/encryptor/vault/suspension.ex` says "this package ships no
  distribution and no persistence for it". `lib/` has no `:erpc`, `:rpc`,
  `:pg` or `Node.list` call today.

The words the answer rests on are this repository's: a **scope** is the
owner of a key, a `:scoped` vault's selector (ADR-0009); its **scope
reference** is the keyed derivation of the selector,
`Encryptor.Envelope.scope_ref/2` (`lib/encryptor/envelope.ex:506`); its
**scope master key** is 32 random bytes per scope per version (ADR-0003
decision 1), held unwrapped as `%Encryptor.Key.Aes{}`, whose `Inspect`
leaves `:material` out (`lib/encryptor/key/aes.ex:80`); a **key row** is what
`provision/2` returned and the host's `:store` answers. The provider reads
the store on every call and checks that every row carries the selector's own
scope reference before any `Decrypt` (private `validate_row/2`,
`lib/encryptor/provider/gcp_kms.ex:557-577`).

The design questions below were ruled by the operator, 2026-12-10, and this
record states them as ruled. One question is not answered here: who may call
the clear, and whether this package gates it. It is open question 1, and no
decision below depends on how it is answered except where a decision says so.

## Decision

**1. The cache is opt-in, lives inside this provider, and with the option
absent nothing changes.** `Encryptor.Provider.GcpKms` gains one option,
`unwrap_cache:`, absent by default. With it absent the provider answers
exactly as it does at `0617911`: one `Decrypt` per row per call, no new
event, no new process. With it set, the provider consults a cache of
unwrapped scope keys inside private `unwrap/3`, after the store read and the
row validation, and before `Decrypt`. The cache is a cache of this
provider's `Decrypt` answers and of nothing else: the store read is not
cached, the keyring-backed AWS provider and `Encryptor.Envelope.unwrap/2`
gain nothing, and there is no single-flight, no refresh-ahead, no negative
caching and no stale-on-error.

**2. The cache key.** An entry is keyed on five values:

```elixir
{scope_ref, version, namespace, crypto_key_name, :crypto.hash(:sha256, wrapped)}
```

`scope_ref`, `version` and `namespace` are the row's, the three fields the
provider already rebuilds the binding from; `crypto_key_name` is the full
`CryptoKey` resource name, `Encryptor.Provider.GcpKms.Api.key_name/2`
(`lib/encryptor/provider/gcp_kms/api.ex:100`), not the bare key id, so two
provider configurations that share one cache but point at different
projects, locations or rings never share an entry; the last element is a
SHA-256 of the row's wrapped bytes. Every input of the `Decrypt` request is
in the key, so a hit means Cloud KMS answered a `Decrypt` for the same
resource name, the same ciphertext and the same binding within `max_age`.

The lookup key is built from a row the store has just answered and that
`validate_row/2` has just matched to the selector. A row the store no longer
answers is never looked up, so it is unreachable through the cache at once,
and a selector whose store answers no row is `{:unknown_key, selector}`
before any cache step, as today.

**3. What an entry holds, and for how long.** An entry holds the unwrapped
32-byte scope master key and the time it was unwrapped. A key is served
while `0 <= now - unwrapped_at < max_age * 1000`, in milliseconds; at
`max_age` it is never served, and a hit does not extend it. An age below
zero (a clock that ran backwards) is a miss and deletes the entry. A failed
`Decrypt` stores nothing and answers what ADR-0007 Amendment B's table says
it answers (private `decrypt_failure/2`, `lib/encryptor/provider/gcp_kms.ex:622-625`);
a wrong-size answer stores nothing and answers
`{:invalid_key_descriptor, :material_size}`.

**4. Both bounds are required, and neither has a default.** The cache
process takes `max_age:` (a positive integer, seconds) and `max_entries:` (a
positive integer, a count), and refuses to start without either. The guide's
example sets `max_age: 60, max_entries: 4_096`; those are an example's
numbers, not the library's. When a store would pass `max_entries`, entries
outside their age window go first; if none is, the entry with the oldest
unwrap time goes. A re-store of a present key replaces its time and keeps one
entry. A sweep deletes every entry outside its age window every
`sweep_interval` milliseconds (default `5_000`, or `:infinity`).

**5. Residency, in plain words.** An entry is deleted, not overwritten. The
BEAM cannot overwrite a binary in place, so what this cache calls removing
a key is deleting its entry: the bytes stay in memory until the runtime
reuses it. An entry is deleted on a lookup that finds it expired, on a
sweep, on a clear, at eviction, and with its table when the owner process
stops. An unwrapped scope key is therefore resident for up to `max_age` plus
the sweep interval per node, where without the cache it lives for one call.
Plaintext scope keys can appear in a crash dump, if the node writes one.

The host's obligation follows: a host that sets `unwrap_cache:` keeps crash
dumps off, or keeps them off retained storage. The owner process is marked
sensitive (`Process.flag(:sensitive, true)`), its table is `:private` to it,
its status and last message are redacted from what a crash report prints,
and the key reaches it inside a closure that `inspect/2` renders opaquely.
None of that removes the obligation: a crash dump can still contain a key.

**6. The cache is a named process the host starts ahead of the vault, and
this is the one exception to `provider.ex`'s sentence.** The host starts
`Encryptor.Provider.GcpKms.UnwrapCache` in its own supervision tree, under a
name it chooses, before the vault that uses it, and the provider addresses it
by that name through `unwrap_cache: [name: name]`. That is a second way for a
provider to have a process, and the sentence in `lib/encryptor/provider.ex`'s
section "`child_spec/1` is the only way a provider gets a process" gains this
one exception, and why, when the code lands.

Why: the vault supervises its own provider and nothing it delegates to. A
store that delegates to this provider, and calls its `init/1` on each read,
is the vault's provider; `GcpKms` is not, so a `child_spec/1` here is never
added to any vault's supervisor, and `init/1` returns a frozen map that
starts nothing. A process the host starts and names is the only shape that
works unchanged under such a store: the option passes through the store's
provider options as given. The cache is the exception and nothing else is:
every other provider process still comes from `child_spec/1`.

The provider's `init/1` validates the option (a `name:` atom, and a `clock:`
zero-arity function returning integer milliseconds, defaulting to
`System.monotonic_time(:millisecond)`) and refuses any other key in it: the
bounds belong to the process, and a bound silently ignored here would read as
set. `init/1` does not require the process to be running.

**7. With the option set and the cache process not running, resolution
bypasses to `Decrypt`, and the bypass is counted.** A lookup that cannot
reach the named process (no process under the name, a timeout, an owner that
is stopping) answers `:bypass`. The provider then calls `Decrypt` as it does
without the option, emits `[:encryptor, :unwrap_cache, :bypassed]`, and
stores nothing. A missing cache can cost calls and can never serve a stale
key; it shows as a count and a bill, not as an error.

**8. The clear: `clear/2` on this node, `clear_cluster/3` across listed
nodes.** Two functions on `Encryptor.Provider.GcpKms.UnwrapCache`:

- `clear(name, target)` deletes the target's entries on this node and
  answers `{:ok, count}`. The target is a scope reference (every version of
  that scope) or `:all`. Any other target is refused with
  `{:error, {:invalid_config, :unwrap_cache, :target}}` and nothing is
  cleared. With no process under the name it answers `{:ok, 0}`.
- `clear_cluster(name, target, opts)` clears this node by a direct
  `clear/2` and every other listed node by `:erpc.multicall/5` of `clear/2`.
  The node list is injectable: `nodes:` defaults to
  `[node() | Node.list()]`, and `timeout:` defaults to `5_000`. It answers
  `{:ok, %{cleared: nodes, failed: nodes}}`. A node with no cache process
  answers `{:ok, 0}` and is listed as cleared; a node that raises, lacks the
  module (a rolling deploy) or does not answer is listed under `failed`. This
  node is cleared even when every remote fails.

The answer is a count, or a node list, and never key material.
`:erpc` is the only distribution call, it is OTP's and adds no dependency,
and it appears in `clear_cluster/3` and nowhere else in `lib/`.

ADR-0010 declined to ship distribution for suspension, because a suspension
is state that every node must agree on and that must outlive a restart, and
agreement is a store's job. A clear agrees on nothing and persists nothing: it
deletes copies that `max_age` deletes anyway, so a best-effort fan-out that
names the nodes it did not reach is the whole of it, and an unreached node
still drops the entry at `max_age`.

Who may call either function, and whether this package gates the call, is
open question 1. This decision stands under the first two of that question's
candidates; the third would withdraw it.

**9. Five telemetry events, as drawn.** Added to ADR-0006 decision 3's closed
list, as that record's decision 3 permits ("Adding a name, a measurement, or
a metadata key is additive"), each a point event named in the past tense:

| Event | Fires | Measurements | Metadata |
|---|---|---|---|
| `[:encryptor, :unwrap_cache, :hit]` | a fresh entry was served | `system_time` | `cache` |
| `[:encryptor, :unwrap_cache, :missed]` | a lookup missed and the provider called `Decrypt` | `duration` (`:native`, the `Decrypt` round trip) | `cache`, `outcome`, and `reason_tag` when `outcome` is `:error` |
| `[:encryptor, :unwrap_cache, :bypassed]` | the cache process could not be reached (decision 7) | `system_time` | `cache` |
| `[:encryptor, :unwrap_cache, :evicted]` | a store at the bound, or a sweep, deleted entries | `count` | `cache`, `reason` (`:expired \| :capacity`) |
| `[:encryptor, :unwrap_cache, :cleared]` | a `clear/2` deleted entries | `count` | `cache`, `target` (`:scope \| :all`) |

`cache` is the cache process's name, an atom. `outcome` and `reason_tag` are
ADR-0006 decision 4's and 5's: an error is reduced to its tag. Nothing else
rides on these events: no scope reference, key id, selector, version,
resource name or material, and ADR-0006 Amendment A's opt-in keyed scope
dimension is not extended to them. `Encryptor.Telemetry` stays the only
module in `lib/` that calls `:telemetry.execute/3`, and `events/0` lists the
five.

**10. ADR-0007 decisions 7 and 8 read as follows with the cache set.**

- **Decision 7, the two version counters.** A new scope master key version is
  a new row, so a new key and a miss. A level-1 rotation re-wraps the row
  under a new `CryptoKeyVersion`, which changes the wrapped bytes and so
  their digest: also a miss. The entry for the old wrapping is never looked
  up again and leaves at `max_age`, at a sweep or at a clear. The cache keys
  on the scope master key version, never on a `CryptoKeyVersion`.
- **Decision 8, the shred.** A store delete makes the scope's entries
  unreachable at once, because the store is still read on every call and the
  lookup key is built from a row it answered; a clear only shortens how long
  the bytes stay resident. A destroyed `CryptoKeyVersion` whose row is still
  in the store is different: a node holding a fresh entry for that row keeps
  serving it until the entry passes `max_age` or is cleared, because a hit
  does not ask Cloud KMS. The same holds for anything else that changes what
  Cloud KMS would answer for the same request. This package still ships no
  shred verb and no clear triggered by one; decision 8 and ADR-0005
  decision 10 stand.

## Consequences

- A host that sets `unwrap_cache:` and starts the process makes one `Decrypt`
  per scope key version per node per `max_age`, instead of one per row per
  call. A host that does not changes nothing.
- An unwrapped scope key is resident in node memory for up to `max_age` plus
  the sweep interval, per node, and a crash dump can contain it. That is the
  price the bound sets, and decision 5's obligation is the host's.
- The vault-level suspension of ADR-0010 is unaffected: its gate, private
  `allowed/3` in `Encryptor.Vault.Resolve`, runs ahead of both provider
  callbacks and therefore ahead of the cache. A refusal at the provider
  (a disabled or destroyed `CryptoKeyVersion`, a revoked binding) reaches a
  node with a fresh entry only at `max_age` or a clear (decision 10).
- A misconfigured cache (the option set, the process never started) costs
  calls, not errors; `:bypassed` is the only signal (decision 7).
- `lib/` gains its first distribution call, in one function (decision 8).
- The `cache` metadata key already in ADR-0006 decision 4's allow-list is a
  `boolean()` on `[:encryptor, :vault, :started]`; on the five events of
  decision 9 it carries the cache process's name. The five events carry no
  `vault` key, because the cache does not know which vault resolved through
  it, and only `:hit` and `:bypassed` carry `system_time`. Both are as drawn,
  and this record is where they are written down.
- The cross-node rows of the code's tests (a `:peer` node running the cache;
  a peer without one) run under a `:distributed` tag that is excluded by tag,
  because this repository's CI starts no distributed node: nothing under
  `.github/` or `test/` starts epmd, passes `--sname` or calls `Node.start`
  or `:peer`, the repository has no `config/`, and `test/test_helper.exs` excludes only the
  `:aws_vectors`, `:python_interop`, `:gcp_kms_integration` and
  `:aws_kms_integration` tags. Those two rows are unproven in CI. The other
  rows of `clear_cluster/3` need no second node and are not tagged.
- No ciphertext shape, key derivation, algorithm, parameter or
  encryption-context field changes. The record is not cryptographic under
  this repository's rule, so code may implement it at proposed under a
  campaign consent that names it, and the maintainer reads it before it is
  accepted (ruled by the operator, 2026-12-10).

## The contract as typespecs

A proposal, not landed code.

```elixir
defmodule Encryptor.Provider.GcpKms.UnwrapCache do
  @moduledoc "A bounded, per-node cache of unwrapped scope keys. See ADR-0012."

  @type name :: atom()
  @type scope_ref :: String.t()
  @type key ::
          {scope_ref(), version :: pos_integer(), namespace :: String.t(),
           crypto_key_name :: String.t(), wrapped_digest :: <<_::256>>}
  @type target :: scope_ref() | :all
  @type option ::
          {:name, name()}
          | {:max_age, pos_integer()}
          | {:max_entries, pos_integer()}
          | {:clock, (-> integer())}
          | {:sweep_interval, pos_integer() | :infinity}

  @spec start_link([option()]) :: GenServer.on_start()

  @spec fetch(name(), key(), now :: integer()) :: {:ok, binary()} | :miss | :bypass

  @spec put(name(), key(), material :: binary(), now :: integer()) :: :ok

  @spec sweep(name(), now :: integer()) :: {:ok, non_neg_integer()}

  @spec clear(name(), target()) ::
          {:ok, non_neg_integer()} | {:error, {:invalid_config, :unwrap_cache, :target}}

  @spec clear_cluster(name(), target(), [{:nodes, [node()]} | {:timeout, timeout()}]) ::
          {:ok, %{cleared: [node()], failed: [node()]}}
end

# Encryptor.Provider.GcpKms, the one added option
unwrap_cache: [name: atom(), clock: (-> integer())]    # absent by default
# init/1 freezes it into the state as
unwrap_cache: nil | %{name: atom(), clock: (-> integer())}

# start_link/1 refusals
{:error, {:missing_config, [:unwrap_cache, :max_age]}}
{:error, {:missing_config, [:unwrap_cache, :max_entries]}}
{:error, {:invalid_config, :unwrap_cache, :max_age | :max_entries | :name | :clock}}

# Encryptor.Telemetry, the five added names
[:encryptor, :unwrap_cache, :hit]
[:encryptor, :unwrap_cache, :missed]
[:encryptor, :unwrap_cache, :bypassed]
[:encryptor, :unwrap_cache, :evicted]
[:encryptor, :unwrap_cache, :cleared]
```

## Worked example: one scope read twice, then cleared

A host starts the cache ahead of the vault that resolves through this
provider:

```elixir
children = [
  {Encryptor.Provider.GcpKms.UnwrapCache,
   name: MyApp.UnwrapCache, max_age: 60, max_entries: 4_096},
  MyApp.ScopedVault
]
```

and adds one line to the provider's options, beside the ones it already
sets:

```elixir
unwrap_cache: [name: MyApp.UnwrapCache]
```

The scope `"scope-42"` has one key row, version 1. The first decrypt under
it reads the store, validates the row, misses, calls `Decrypt` once, stores
the key, and emits `[:encryptor, :unwrap_cache, :missed]` with
`outcome: :ok`. A second decrypt under `"scope-42"` 20 seconds later reads the
store again, validates the row again, finds a fresh entry, makes no
`Decrypt`, and emits `:hit`. A decrypt 60 seconds after the unwrap is a miss
and calls `Decrypt` again.

A decrypt under `"scope-43"` whose store answers its own row misses on its
own key: the first element of the key differs, so `"scope-42"`'s entry is
never a candidate. If the store answered `"scope-42"`'s row for
`"scope-43"`, the provider refuses it with
`{:invalid_key_descriptor, :invalid_row}` before any cache step.

To drop `"scope-42"`'s entries on every connected node, host code computes
the scope reference with the reference subkey it already holds and calls:

```elixir
ref_42 = Encryptor.Envelope.scope_ref(reference_subkey, "scope-42")

{:ok, %{cleared: cleared, failed: []}} =
  Encryptor.Provider.GcpKms.UnwrapCache.clear_cluster(MyApp.UnwrapCache, ref_42, [])
```

Each node that held an entry emits `:cleared` with `count: 1` and
`target: :scope`, and the next decrypt under `"scope-42"` on any of them calls
`Decrypt` again. Had a node been unreachable it would be listed under
`failed`, and its entry would leave at `max_age`.

If `MyApp.UnwrapCache` is not running, both decrypts succeed, each calls
`Decrypt`, and each emits `:bypassed`.

## Open questions

1. **Who may call the clear, and does this package gate it?** `clear/2` and
   `clear_cluster/3` delete entries in node memory; a call costs at most one
   extra `Decrypt` per scope key version per node, and its answer, a count,
   says whether the scope had entries on that node. This package cannot
   identify a caller. The candidates:
   - (a) No gate in the library: the functions are documented as callable by
     any code on a connected node, the answer is a count and a node list
     only, and the host owns authorization.
   - (b) A clear token given at start: the cache process takes a
     `clear_token:` when it starts and refuses a clear that does not carry
     it.
   - (c) No clear in the library at all: a host that needs the entries gone
     stops and restarts the cache process, and decision 8 is withdrawn.

   This record chooses none of them. Owner: the operator.

## Amendment A (2026-12-10): open question 1 is answered, no gate in the library

Status: accepted (2026-12-10, encryptor 0.10.0), proposed 2026-12-10.

This Amendment answers the record's open question 1, "Who may call the
clear, and does this package gate it?" (section "Open questions"), with its
candidate (a), ruled by the operator, 2026-12-10.

**A1. This package does not gate the clear, and the host owns
authorization.** `clear/2` and `clear_cluster/3` carry no token, no check
and no caller rule. They are documented as callable by any code on a
connected node: code on the node may call `clear/2` as it may call any
exported function, and any node connected to it may reach it the same way.
This package adds no authority that Erlang distribution does not already
grant, and it ships no web, job or admin surface that reaches either
function. Who in the host may trigger a clear is the host's rule.

**A2. The answer is a count and a node list only.** `clear/2` answers
`{:ok, count}` and `clear_cluster/3` answers
`{:ok, %{cleared: nodes, failed: nodes}}`, as decision 8 states; neither
carries key material, a key id or a resource name. The count says whether
the scope had entries on that node, so a host does not hand it to a caller
it would not let read that fact.

**A3. What a wrongful clear costs.** A clear deletes entries in node memory
and nothing durable: a call made by code the host did not mean to allow
costs at most one extra `Decrypt` per scope key version per node.

Decision 8 stands under this answer, as that decision says it stands under
candidates (a) and (b). Candidates (b), a clear token given at start, and
(c), no clear in the library, are not taken. The record's open question 1 is
closed by this Amendment; the question's text above is not edited.

Nothing above changes. No decision is amended and no line above is edited.

## Note (2026-12-10): the record and Amendment A are accepted on 0.10.0

The record's Status line now reads `accepted (2026-12-10, encryptor
0.10.0)`, Amendment A's reads `accepted (2026-12-10, encryptor 0.10.0),
proposed 2026-12-10`, and the index row reads `accepted (2026-12-10,
amended)`; the index lists an amendment through that suffix, not in a row of
its own. The maintainer reads this record before it is accepted (ruled by
the operator, 2026-12-10), so this flip merges only on his word.

The code shipped in encryptor 0.10.0: the commit tagged `v0.10.0`
(`55c413a`), published on Hex by the release workflow's run
https://github.com/riddler/encryptor/actions/runs/48666743257, which
succeeded. Every claim below was re-verified at `55c413a`, which was also the
tip of `main` when this Note was written. The commits on the files the
record cites after the record merged are the implementation (`2b26d8e`), its
non-integer clock cure (`009d53e`), two commits that change only tests
(`96ff416`, `6b5a1b2`) and the release commit. Line numbers below are at
`55c413a`; the record's own cites were read at `0617911`, as its Context
says.

- **Decision 1.** `Encryptor.Provider.GcpKms`'s private `unwrap/3`
  (`lib/encryptor/provider/gcp_kms.ex:651`) sends a state whose
  `unwrap_cache` is `nil` straight to `decrypt_row/3` (`:703`), the
  pre-cache body; with the option set (`:653`) the cache is consulted after
  `rows/2` (`:565`) has read the store and `validate_row/2` (`:610`) has
  matched every row, and before `Decrypt`. Outside this provider and the
  cache module, `lib/` names the cache only in `Encryptor.Telemetry` and in
  `lib/encryptor/provider.ex`'s moduledoc, so the AWS provider and
  `Encryptor.Envelope.unwrap/2` gain nothing.
  The test "without the option, one Decrypt per call and no cache event"
  pins the absent case.
- **Decision 2.** `cache_key/2` (`gcp_kms.ex:691`) builds
  `{row.scope_ref, row.version, row.namespace, Api.key_name(state,
  row.key_id), :crypto.hash(:sha256, row.wrapped)}`; `Api.key_name/2`
  (`lib/encryptor/provider/gcp_kms/api.ex:100`) is the full resource name.
  A selector whose store answers no row is `{:unknown_key, selector}` from
  `rows/2` before any cache step (test "no row is unknown_key before any
  cache step, warm or not").
- **Decision 3.** `Encryptor.Provider.GcpKms.UnwrapCache`'s `fresh?/3`
  (`lib/encryptor/provider/gcp_kms/unwrap_cache.ex:339`) serves while
  `0 <= now - unwrapped_at < max_age_ms`; the `:fetch` call (`:274`) deletes
  an entry that is not fresh, a backwards clock included, and a hit writes
  nothing. In `unwrap/3`, only an `{:ok, %Aes{}}` result is put; a failed
  `Decrypt` answers through `decrypt_failure/2` (`gcp_kms.ex:723-726`), and
  a wrong-size answer answers `{:invalid_key_descriptor, :material_size}`
  from `decrypt_row/3`, neither stored.
- **Decision 4.** `configure/1` (`unwrap_cache.ex:405`) requires `max_age`
  and `max_entries` as positive integers, with no default, and defaults
  `sweep_interval` to `5_000` or takes `:infinity`. `make_room/2` (`:346`)
  runs only for a key not yet present, expires first, and evicts the oldest
  unwrap time (`evict_oldest/1`, `:369`) only when nothing expired.
- **Decision 5.** `init/1` (`:265`) sets `Process.flag(:sensitive, true)`
  and creates a `:private` table; `format_status/1` (`:328`) redacts the
  message and the state; `put/4` (`:174`) sends the material inside a
  closure. Entries are deleted, by `:ets.delete/2`, `select_delete/2` or
  `delete_all_objects/1`, and a re-store of a present key (decision 4)
  replaces the object through `:ets.insert/2` (`:291`); in each case the old
  binary is left for the runtime to reuse, never overwritten in place, and
  the table goes with its owner.
- **Decision 6.** The provider's private `unwrap_cache/1` (`gcp_kms.ex:805`)
  accepts only `:name` and `:clock`, refuses any other key, and does not
  look the process up. `lib/encryptor/provider.ex` carries the one exception
  under "`child_spec/1` is the only way a provider gets a process".
- **Decision 7.** `fetch/3` (`unwrap_cache.ex:161`) catches an exit and
  answers `:bypass`; `unwrap/3` then emits `:bypassed`, calls `Decrypt` and
  stores nothing (test "a cache process that is not running is bypassed").
- **Decision 8 and Amendment A.** `clear/2` (`unwrap_cache.ex:201`) answers
  `{:ok, count}`, `{:ok, 0}` with no process, and refuses any target that is
  neither a binary nor `:all` with `{:error, {:invalid_config, :unwrap_cache,
  :target}}`. `clear_cluster/3` (`:223`) defaults `nodes:` to
  `[node() | Node.list()]` and `timeout:` to `5_000`, clears this node by a
  direct `clear/2` and the others by one `:erpc.multicall/5`, and lists any
  answer but `{:ok, count}` under `failed`. Neither carries a token, a check
  or a caller rule, and neither answer carries key material (test "no caller
  check, and no material in the answer"). `:erpc` appears in `lib/` only in
  `clear_cluster/3`.
- **Decision 9.** `Encryptor.Telemetry`'s `@unwrap_cache_events` (`:167`)
  are the five names, `events/0` (`:242`) lists them, and the five emitters
  (`:382-434`) put exactly the record's measurements and metadata;
  `:telemetry.execute/3` is still called only from `Encryptor.Telemetry`.
- **Decision 10.** The key carries the row's scope master key version and
  the digest of the wrapped bytes, never a `CryptoKeyVersion`, so both
  counters miss as the record says; `lib/` ships no shred verb and no clear
  triggered by one.
- **Consequences.** `Encryptor.Vault.Resolve`'s private `allowed/3`
  (`lib/encryptor/vault/resolve.ex:112`) runs before both provider callbacks
  (`:60`, `:75`). The two cross-node rows are under `@describetag
  :distributed` in `test/encryptor/provider/gcp_kms/unwrap_cache_test.exs`,
  `test/test_helper.exs` excludes that tag, and no job in
  `.github/workflows/ci.yml` runs it, so they are still unproven in CI; the
  other `clear_cluster/3` rows need no second node and run untagged.

Superseded sentences. Three sentences describe the code as it stood at
`0617911`, before this record's own implementation, `2b26d8e`, changed it:
the Context's "no `unwrap_cache` string exists in `lib/`", the Context's
"`lib/` has no `:erpc`, `:rpc`, `:pg` or `Node.list` call today", and the
Consequences' "nothing under `.github/` or `test/` starts epmd, passes
`--sname` or calls `Node.start` or `:peer`" with "`test/test_helper.exs`
excludes only" the four tags it names. At `55c413a`, `lib/` names the cache,
`clear_cluster/3` holds the one `:erpc` call and the one `Node.list` call,
and the `:distributed` rows call `Node.start` and `:peer`, which
`test/test_helper.exs` excludes by a fifth tag. The point those sentences
carried holds: CI still starts no distributed node.

Three shipped behaviours the record does not state, none contrary to it:

- A provider `clock:` that answers anything but an integer is treated as
  decision 7's bypass: `unwrap/3` does not call `fetch/3`, emits
  `:bypassed`, calls `Decrypt` and stores nothing (`009d53e`; test "a clock
  that answers no integer is bypassed, and nothing raises"). Decision 6 has
  the clock answer integer milliseconds, so the record does not describe such
  a clock.
- `start_link/1`'s `configure/1` refuses a `name:` of `nil` and accepts any
  other atom, while the provider's `unwrap_cache/1` refuses `nil`, `true` and
  `false`. Both read "a `name:` atom" narrowly. `start_link/1` also refuses a
  missing `name:` with `{:missing_config, [:unwrap_cache, :name]}` and a bad
  `sweep_interval:` with `{:invalid_config, :unwrap_cache, :sweep_interval}`,
  which the typespec section's refusal list, "a proposal, not landed code",
  does not name.
- `clear_cluster/3` clears this node only when `node()` is in its `nodes:`
  list (`unwrap_cache.ex:228-231`). With the default list, or any list that
  includes `node()`, decision 8's "clears this node by a direct `clear/2`"
  and "This node is cleared even when every remote fails" hold, and the
  tests "with no peers, clears this node" and "the local clear happens even
  when every remote fails" pin them. An injected `nodes:` that leaves
  `node()` out does not clear this node, and the answer lists it under
  neither `cleared` nor `failed`.

Sentences that name the record's own status and are met by this Note rather
than edited: the Consequences' "code may implement it at proposed ... and
the maintainer reads it before it is accepted", the typespec section's "A
proposal, not landed code." (the typespecs above are now the code's, with the
two refusals named above added), and ADR-0007's Note of 2026-12-10, which
calls this record proposed and is not edited here.

No decision changes, no line above is edited other than the two Status
lines, and this Note carries no status of its own.
