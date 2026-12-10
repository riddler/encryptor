# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Entries for unreleased work are not written here directly. Each issue drops a
fragment in [`changelog.d/`](https://github.com/riddler/encryptor/blob/v0.10.0/changelog.d/README.md); the fragments are assembled
into a version section at release. See that README for the format and for when a
change warrants an entry at all.

## [0.10.0] - 2026-12-10

### Added

- `Encryptor.Provider.GcpKms` takes a new `unwrap_cache:` option naming a running `Encryptor.Provider.GcpKms.UnwrapCache`, a bounded, per-node cache of unwrapped scope keys the host starts ahead of the vault with a required `max_age:` (seconds) and `max_entries:`, so a second resolution of one scope key version inside `max_age` makes no Cloud KMS `Decrypt`; with the option absent the provider behaves exactly as before.
- A cached scope key is resident in node memory for up to `max_age` plus the sweep interval, and an entry is deleted, not overwritten, so a crash dump can contain it: a host that sets `unwrap_cache:` keeps crash dumps off or off retained storage.
- `Encryptor.Provider.GcpKms.UnwrapCache.clear/2` deletes one scope's entries, or all, on this node, and `clear_cluster/3` does so on every listed node and names the nodes it did not reach; neither is gated by the library, the host decides who may call them, and each answers a count or a node list only.
- With the option set and the cache process not running, or a `clock:` that answers anything but an integer, resolution calls `Decrypt` as before and stores nothing; a failed `Decrypt` is never cached.
- The telemetry events `[:encryptor, :unwrap_cache, :hit | :missed | :bypassed | :evicted | :cleared]` join `Encryptor.Telemetry.events/0`; they carry the cache's name and never a scope reference, key id, selector, version or key material.

## [0.9.0] - 2026-10-20

### **Breaking**

- A vault now refuses on decrypt and rekey, as `:decrypt_failed`, a message whose algorithm suite is neither its configured `:algorithm_suite_id` nor listed in the new `:accept_suites` option (default empty); a host whose stored messages use another suite lists that suite in `:accept_suites` while it re-encrypts them with `rekey/2`, then removes it (ADR-0001 Amendment D).
- A vault now refuses on decrypt, as `:decrypt_failed`, a per-call context key the message's stored context lacks; a key `:required_context` names is checked as before. A host whose stored messages were written without a key its readers now pass sets the new `:legacy_context` option to `:accept` (default `:refuse`) while re-encrypting those pre-context ciphertexts, then sets it back (ADR-0004 Amendment C).

## [0.8.1] - 2026-10-12

### Fixed

- The Cloud KMS provider's `provision` now answers a store's invalid key descriptor as the read path does, passing the store's own refusal through instead of `{:key_unavailable, selector}`.
- `Encryptor.Vault.derive/3` returns `{:error, %Encryptor.Error{}}` where it used to raise an `ArgumentError`: an out-of-range `:length` (`{:invalid_config, :length, :out_of_range}`), an empty purpose (`{:invalid_config, :purpose, :empty}`) and a purpose holding `"/"` (`{:invalid_config, :purpose, :contains_separator}`).
- The Cloud KMS provider now refuses a key-store row naming another scope: on `encryption_key` and `decryption_keys`, a row whose `scope_ref` is not the one derived from the selector is answered `{:invalid_key_descriptor, :invalid_row}` before any `Decrypt`, where it used to unwrap under its own binding and hand back the other scope's key.
- A provider's re-mint refusal, `{:key_name_in_use, selector}`, now answers `{:invalid_key_descriptor, :provider_off_contract}` when it comes from `encryption_key/2` or `decryption_keys/2`, where it used to reach the caller as `{:key_name_in_use, selector}`; the term stays in contract from `provision/2` only.
- A vault's suspended set is now a `:protected` ETS table that only the vault's own process writes, so a suspension is set or lifted only through `suspend/2`, `reinstate/2` or a shared store's refresh; any other process in the node that writes the table directly now raises `ArgumentError` from ETS, where it used to set or lift a suspension silently. Reads, and every answer the two verbs give, are unchanged.
- `Encryptor.Envelope.unwrap/2` and `rewrap/2` now refuse a wrapped-key row whose `name` is not the name its `scope_ref` and `version` derive, or whose `bits` is not 256, with `{:invalid_key_descriptor, {:invalid_wrapped_key_field, :name}}` or `{:invalid_key_descriptor, {:invalid_wrapped_key_field, :bits}}`, where a drifted `name` used to unwrap into a descriptor carrying it and rewrap carried both columns forward. On `unwrap/2` two refusals change their detail: a `bits` that is not 256 used to be refused with `{:key_length_mismatch, bits, 256}` (for 128 or 192) or `{:invalid_key_field, :bits, :unsupported}` (any other value), and a `name` that is empty, not a string or not printable used to be refused with `{:invalid_key_field, :name, :empty | :not_a_string | :not_printable}`; each now names the column as above. A row whose blob was wrapped for another scope or version is refused with `:decrypt_failed` as before.
- The 0.8.0 entry on engine answers named the boundary as `{:ok, _}` and `{:error, _}`; the exact boundary is `{:ok, %{plaintext: _}}` and `{:error, _}`: `Encryptor.Vault.decrypt/3` and `Encryptor.Vault.rekey/3` (and a vault's generated `decrypt/2` and `rekey/2`) return the plaintext only for an engine answer of `{:ok, %{plaintext: _}}`, and any other `{:ok, _}` is answered `{:error, %Encryptor.Error{reason: :decrypt_failed}}` carrying `:unexpected_engine_result` in `:engine`, as it already was in 0.8.0.

## [0.8.0] - 2026-10-07

### **Breaking**

- A root vault's `decrypt/2` and `rekey/2` no longer open a scope-key wrapping: a host that read key material out of a wrapping through `decrypt/2` reads the key descriptor from `Encryptor.Envelope.unwrap/2` instead, and a wrapping is moved onto a new root with `Encryptor.Envelope.rewrap/2`.
- `Encryptor.Vault.provision/2` on `Encryptor.Provider.GcpKms` now refuses a scope its store already holds a row for with the new reason `{:key_name_in_use, selector}` (telemetry tag `:key_name_in_use`), before any GCP call, instead of minting new bytes under the version-1 name the stored row carries. A name whose rows a shred deleted is not visible to it, and `Encryptor.Envelope.provision/3` sees no store at all: refusing a version a store has already used stays the store's.
- `Encryptor.Vault.derive/3` and a vault's generated `derive/2` now refuse the purposes `"root-wrap"`, `"scope-ref"` and the retired `"tenant-ref"` with `{:error, %Encryptor.Error{reason: {:invalid_config, :purpose, :reserved}}}`, before the key provider is consulted, as the function's docs already said they would; a caller that passed one of them derives under a purpose of its own instead, which yields different bytes, so an index or token built under a reserved purpose is rebuilt under the new one.
- Requires `aws_encryption_sdk ~> 1.1`, whose message header follows the AWS Encryption SDK specification for required encryption context: a vault's required pairs (every `:scoped` vault's `scope_ref`, and the keys in `:required_context`) are authenticated and bound to the message but no longer stored in its header, and `Encryptor.Message.describe/1` no longer shows them. Messages written earlier still decrypt and rekey. An `aws_encryption_sdk` 1.0.x reader cannot read a message the new engine writes with required context, so upgrade every reader before any writer.

### Changed

- `rekey/2` takes, as `:encryption_context`, the vault's required pairs that the message's header does not store and the vault does not compose itself; any other key is still `{:reserved_context_key, key}`. A message written with required context on `aws_encryption_sdk` 1.1 rekeys only with those pairs from whatever owns the row (without them, `{:missing_required_context_keys, keys}`); a message written earlier rekeys with no option, as before.
- `decrypt/2` hands the engine only the pairs the message's header stores or the vault requires, so a key a reader passes that the message never carried is still ignored on the new engine.
- `Encryptor.Envelope.unwrap/2` and `rewrap/2` work through a root vault that requires the envelope's binding keys on the new engine, which no longer stores them: the binding is checked against the engine's unwrap instead of the header.
- `rekey/2` with a non-empty `:encryption_context` on a ciphertext whose header cannot be parsed now answers `:decrypt_failed`, where it answered `{:reserved_context_key, key}`: the header is parsed to check the option.
- `rekey/2` composes the vault's context before it consults the provider, so a context the vault cannot compose is reported ahead of a provider failure.
- `Encryptor.Envelope.unwrap/2` and `rewrap/2` answer `{:vault_not_started, vault}` for a root vault that is not running before they read the wrapping's header, so a malformed or foreign wrapping under a stopped root vault reports the stopped vault rather than `:decrypt_failed`.
- Every cache partition id for an AES key changes once, on both the encryption and the decryption side, so a node's warm materials cache is cold after it first runs this version. A single retired version now stops decrypting at once on a warm cache, instead of serving from the cache until it is drained. Any change to a scope's candidate list, a newly minted version included, makes that scope's reads miss the cache once.
- Messages a vault writes now read in the AWS Encryption SDK for Python, and Python's messages read in a vault, on both suites and both context profiles.

### Fixed

- `Encryptor.Vault.decrypt/3` and `Encryptor.Vault.rekey/3`, and a vault's generated `decrypt/2` and `rekey/2`, now return `{:error, %Encryptor.Error{reason: :decrypt_failed}}` (the bang forms raise it) for a message whose stored encryption context carries a key under the package's `encryptor-` prefix, which every scope-key wrapping `Encryptor.Envelope.provision/3` writes does; before, a root vault's own `decrypt/2` opened a wrapping and returned the bare scope master key, which the package documents that no function returns.
- `Encryptor.Vault.decrypt/3` and `Encryptor.Vault.rekey/3` (and a vault's generated `decrypt/2` and `rekey/2`) now return `{:error, %Encryptor.Error{reason: :decrypt_failed}}` for a message followed by trailing bytes, or any other engine answer outside `{:ok, _}` and `{:error, _}`, instead of raising a `CaseClauseError` whose text rendered the parsed message; an answer outside that pair carries `:unexpected_engine_result` in `:engine` rather than the engine's term, and on `aws_encryption_sdk` 1.1 a message followed by trailing bytes carries the engine's own `:trailing_bytes`.
- A vault whose `:required_context` names a key a caller is refused on its profile now refuses to start with `{:invalid_config, :required_context, {:reserved_key, key}}`, instead of starting and then failing every encrypt a caller makes. On a `:scoped` vault that newly covers `"scope_id"`, `"tenant_id"` and keys under the reserved `aws-crypto-` and `encryptor-` prefixes, while `"scope_ref"` stays allowed because the vault supplies it. On a `:single` vault it newly covers keys under the `aws-crypto-` prefix and every `encryptor-` key other than the four `Encryptor.Envelope` binds a wrapped key to (`"encryptor-purpose"`, `"encryptor-scope-ref"`, `"encryptor-key-version"` and `"encryptor-key-namespace"`), which a root vault may still require.
- After a scope is shredded and provisioned again under the same key name, a message written under the shredded bytes no longer decrypts again from a warm cache entry, and the next write no longer reuses a cached data key wrapped under the shredded bytes, which left that message unreadable once the cache was dropped. Both cache partitions now carry a fingerprint of the key material.
- `rekey/2` and `Encryptor.Envelope.rewrap/2` now work on the default signing suite `0x0578`: the re-encrypt leaves out the engine's own verification-key pair, which the engine refused from a caller, and the engine writes a fresh one.
- `inspect/2` of an `Encryptor.Error` no longer renders the `:engine` term or the detail of `{:invalid_config, key, detail}` and `{:invalid_key_descriptor, detail}`, so wherever such an error is printed - a log line, a crash report, a supervisor's report of a vault that refused to start - it no longer shows a provider's own failure term, which may hold key material. The error renders as `#Encryptor.Error<...>` with those values shown as `"[redacted]"`; the struct's fields are unchanged, and code that needs the term still reads `error.engine`.
- A provider's `{:unknown_key, _}` or `{:key_unavailable, _}` answer now reaches the caller as `{:unknown_key, selector}` or `{:key_unavailable, selector}` with the selector the vault asked about, rather than whatever the provider put beside the tag, which `Exception.message/1` rendered. A provider answer of `{:provider_not_started, _}`, `{:missing_optional_dependency, _}` or `{:not_provisionable, _}` whose second element is not an atom is now `{:invalid_key_descriptor, :provider_off_contract}`, and an `init/1` failure of `{:missing_config, _}` that is not a list of atoms, `{:invalid_config, _, _}` with a key that is not an atom, or `{:missing_optional_dependency, _}` with a name that is not an atom is now `{:invalid_config, :provider, :init}`, each with the provider's term in `:engine`.

## [0.7.0] - 2026-10-06

### **Breaking**

- The wire format moves to v2 (ADR-0009 Amendment A): every string the package writes that named the key's owner now says scope. The context key `"tenant_ref"` is now `"scope_ref"`; the key name `"t/<ref>/v<n>"` is now `"s/<ref>/v<n>"`; the wrapping-context key `"encryptor-tenant-ref"` is now `"encryptor-scope-ref"`; the wrap purpose `"tenant-key-wrap"` is now `"scope-key-wrap"`; the default namespace `"encryptor-tenant"` is now `"encryptor-scope"`, in `Encryptor.Envelope` and in `Encryptor.Provider.GcpKms`; the root purpose `"tenant-ref"` is now `"scope-ref"`; its HKDF label `"encryptor/v1/tenant-ref"` is now `"encryptor/v1/scope-ref"`; and the Cloud KMS provider's default `:key_id_prefix` `"t-"` is now `"s-"`, which changes every default `CryptoKey` id. Every string above is now a pinned constant: respelling any of them again means re-encrypting every ciphertext and wrapped key written under the old spelling, not a key rotation.
- Nothing written by 0.6.x or earlier opens under 0.7.0: a wrapped key it wrote does not unwrap, a ciphertext it wrote does not decrypt, and there is no fallback read and no migration helper. A host with nothing stored upgrades by changing its dependency; a host holding rows written by 0.6.x or earlier stays on 0.6.x, because re-encrypting them under 0.7.0 needs a v1 read path this package does not ship.
- Pass `"scope-ref"` to `Encryptor.Envelope.root_subkey/2` where you passed `"tenant-ref"`: the reference subkey, and with it every scope reference, is derived under the new label. `Encryptor.Envelope.subkey/2` refuses `"root-wrap"`, `"scope-ref"` and the retired `"tenant-ref"`.
- `"tenant_ref"` stays a reserved context key on both vault profiles, beside `"scope_ref"`, so a caller sending it gets `{:reserved_context_key, "tenant_ref"}`; `"scope_id"` and `"tenant_id"` stay reserved on a `:scoped` vault.
- A KMS key policy, audit query or support tool that reads the `"tenant_ref"` encryption-context key, or a deployment that names Cloud KMS keys by the old `"t-"` ids, must change to the v2 spelling; a deployment that must keep naming an existing `CryptoKey` passes `namespace: "encryptor-tenant"` and `key_id_prefix: "t-"`, but wrappings written under v1 bindings in it still do not unwrap.

## [0.6.1] - 2026-10-05

A documentation release. The library's code is unchanged from 0.6.0.

### Changed

- The README is now a short introduction: what the package is, why it
  exists, how to install it and one basic-usage example, followed by a
  Documentation section that lists the guides and the main reference pages
  under the question each answers.
- The hexdocs sidebar groups its pages by kind: Tutorials (Getting started),
  How-to guides (sourcing secrets at start; rotating, retiring, shredding and
  suspending keys) and Explanation (Choosing the scope; the security model).
  The README and this changelog stay ungrouped at the top.
- A new page, "The security model: keys, scopes and envelopes", explains the
  three levels of keys, why a scope's key is random and stored rather than
  derived, what the encryption context binds, why decrypt failures look
  alike, and what the model does not protect against.
- The two how-to guides are retitled "How to source secrets at start" and
  "How to rotate, retire, shred and suspend keys"; their file names and links
  are unchanged.

## [0.6.0] - 2026-09-30

### **Breaking**

- **Breaking:** a vault refuses to start on an option it does not read, where
  it used to ignore it. The refusal is `{:invalid_config, layer,
  {:unknown_options, keys}}`, naming the layer (`:use`, `:app_env`,
  `:start_link` or `:init`) and the sorted unknown keys. Rename or remove each
  listed option - the pre-rename `:telemetry_tenant_ref` is
  `:telemetry_scope_ref` - and set `:otp_app` only in `use Encryptor.Vault`.
- **Breaking:** `Encryptor.Provider.GcpKms` answers a `Decrypt` that Cloud
  KMS refuses with HTTP 400 or 404 (an AAD mismatch, a key or version that is
  not there) as `{:invalid_key_descriptor, {:kms_refused, status}}` from
  `encryption_key/2` and `decryption_keys/2`, where it answered
  `{:key_unavailable, selector}`; an IAM denial, a throttle, a server error
  and a transport or token failure still answer `{:key_unavailable,
  selector}`. Match the new term wherever a caller handled a refused row as
  `:key_unavailable`, and stop retrying it.

### Fixed

- A write after a new key version is minted wraps its data key under that
  version at once, even when the vault's materials cache is warm. The write
  side's cache partition id now carries the resolved key as well as the
  vault and the selector, so the entry from before the mint is no longer
  found; `rekey/2`'s write half gets the same fix. Upgrading changes every
  write-side partition id once: the first write per context after the deploy
  is a cache miss (on the KMS path, one KMS call). Messages, stored rows and
  the read side are unchanged.
- Under a shared suspension store, a `suspend/2` or `reinstate/2` that
  answered `{:suspension_store_unavailable, store}` on its five-second timeout
  is no longer performed seconds later with a second
  `[:encryptor, :suspension, :changed]` event, and a store whose `list/1`
  hangs no longer blocks every write behind it: a refresh gives the store five
  seconds.

## [0.5.0] - 2026-09-24

### **Breaking**

- **Breaking:** the key's owner is now called a *scope*, and the Elixir names
  that said *tenant* are renamed with no deprecated aliases. The context
  profile `:tenant` is now `:scoped`; `:tenant` is refused at start as
  `{:invalid_config, :context_profile, :unknown}`, so change
  `context_profile: :tenant` to `context_profile: :scoped` in every vault's
  configuration. Nothing stored changes: every wire spelling, the
  `"tenant_ref"` context key included, keeps its 0.4.1 bytes, so every
  ciphertext and wrapped key 0.4.1 wrote decrypts and unwraps with no
  migration.
- **Breaking:** `Encryptor.Envelope.tenant_ref/2` is now
  `Encryptor.Envelope.scope_ref/2`, and `Encryptor.Context.tenant_ref_key/0`
  is now `Encryptor.Context.scope_ref_key/0`. Both return exactly what the old
  names returned; rename the calls.
- **Breaking:** the `:tenant_ref` field of `%Encryptor.Envelope.WrappedKey{}`
  and the `tenant_ref` key of `Encryptor.Provider.provisioned()` are now
  `:scope_ref`. Rename the field wherever a store builds a `WrappedKey` or a
  provider returns a provisioned row, including the rows a
  `Encryptor.Provider.GcpKms` `:store` function answers, which are otherwise
  refused as `{:invalid_key_descriptor, :invalid_row}`. The value, and any
  column a store keeps it in, is unchanged.
- **Breaking:** the vault option `:telemetry_tenant_ref` is now
  `:telemetry_scope_ref`, and the telemetry metadata key it adds, `:tenant_ref`,
  is now `:scope_ref`. Rename the option and any handler or metric tag that
  reads the key. The error terms follow: `{:invalid_config,
  :telemetry_tenant_ref, _}` is now `{:invalid_config, :telemetry_scope_ref, _}`,
  and `{:invalid_key_descriptor, {:invalid_wrapped_key_field, :tenant_ref}}` is
  now `{:invalid_key_descriptor, {:invalid_wrapped_key_field, :scope_ref}}`.
- **Breaking:** a `:scoped` vault refuses a caller-supplied `"scope_id"`
  context key as `{:reserved_context_key, "scope_id"}`, beside `"tenant_id"`,
  which stays refused. Send neither; `:key` names the scope.

### Added

- `Encryptor.Vault.Suspension.Store` is the behaviour a vault's suspended set is agreed through, and the new vault option `:suspension_store` takes a `{module, opts}` pair implementing it; the default, `Encryptor.Vault.Suspension.Store.Ets`, keeps today's per-node set that is lost on restart, so a vault that names no store behaves exactly as before.
- Under a shared store the host implements, `Encryptor.Vault.suspend/2` and `Encryptor.Vault.reinstate/2` take effect on this node once the store accepts the write and on every other node sharing it within the new `:suspension_poll_interval` option (milliseconds, default `5_000`), across restarts; until a node first reads the store it denies every scope, and a failed read keeps the last set it read.
- `suspend/2` and `reinstate/2` answer `{:suspension_store_unavailable, store}` when the store refuses, exits or raises, and change nothing locally; the error vocabulary and `Encryptor.Telemetry.reason_tag/1` gain the term.
- The telemetry event `[:encryptor, :suspension, :changed]` fires on every `suspend/2` and `reinstate/2`, and under a shared store on every refresh that changed the view, failed, or recovered; its metadata is `vault`, `action`, `store`, `outcome` and, on failure, `reason_tag`, and it never carries the selector.

### Fixed

- `Encryptor.Kdf.slow_hash/3` names the offending key when a complete
  parameter set carries a zero or negative `:memory_kib`, `:iterations` or
  `:parallelism`, instead of reporting the completeness constraint the set
  already satisfies.

## [0.4.1] - 2026-09-13

### Fixed

- `Encryptor.Kdf.slow_hash/3` refuses a zero or negative `:memory_kib` with
  the documented `ArgumentError` instead of raising `ArithmeticError` out of
  the log-2 conversion.
- `Encryptor.Provider.GcpKms`'s start-time check now names `:goth` when the
  `:goth` option is a `{module, name}` pair whose first element is not a
  module. It previously reported `{:invalid_config, :provider, :http_client}`,
  sending an operator to the option that was correct.
- `Encryptor.Provider.GcpKms` validates a stored key row against the one
  width it provisions. A hand-edited row declaring `bits: 128` or `192` is
  refused as `{:invalid_key_descriptor, :invalid_row}` at validation, where
  it previously passed and surfaced as a material-size failure one call
  later. [added 2026-09-14; the change shipped in 0.4.1, whose fragment
  named only the `:goth` half above]

## [0.4.0] - 2026-09-13

### **Breaking**

- **Breaking:** a cache's `:max_messages` now defaults to `10_000` rather than
  `100`. A vault that configures `:cache` without naming `:max_messages` keeps
  a data key for a hundred times as many messages as before; to keep the old
  bound, set `cache: [max_age: ..., max_messages: 100]` explicitly. Nothing
  else moves: `:max_bytes` is still 1 GiB, `:recycle_after` is still
  `20 * max_age`, `:max_age` is still required with no default, and `:cache`
  still defaults to `false`, so a vault that has not opted into the cache is
  unaffected. `:max_messages` is the bound that fires on an active partition,
  and at `100` it asked the provider's keyring for fresh material roughly 858
  times a second on the measured machine; `10_000` amortizes that where a
  cache miss is a network call, and stays five orders of magnitude below the
  engine's own 2^32 ceiling (ADR-0001 amendment A, A1 to A4).

### Added

- Telemetry: the vault emits `[:encryptor, :vault, :started | :stopped |
  :start_refused]` and `[:encryptor, :cache, :recycled]`, and
  `Encryptor.Telemetry.events/0` is the attach list. Metadata is an
  allow-list - no plaintext, key, context value, selector or partition id
  reaches a handler.
- Telemetry: `encrypt/2`, `decrypt/2` and `rekey/2` each emit a
  `[:encryptor, <operation>, :start | :stop]` span pair, with a nested
  `[:encryptor, :provider, :start | :stop]` span around key resolution
  carrying the provider module, the callback, the outcome, the failure's
  `reason_tag` and the candidate count. A failure's stop half carries the
  tag alone, never the reason term and never the engine's.
- Vaults take `telemetry_tenant_ref: true` (default `false`, refused on a
  `:single` vault) to add `tenant_ref` - the keyed 22-character reference,
  never the partition id - to those span halves. It is a disclosure
  decision: anyone holding the vault's reference subkey can re-identify it.
  See `Encryptor.Telemetry`.

### Changed

- A vault's `:slow_hash` parameters are declared as a keyword list only: the
  map shape, which no record names, is now refused at start with
  `{:invalid_config, :slow_hash, :shape}`, so a host handing a frozen set from
  one vault to another passes it through `Map.to_list/1`.
- `Encryptor.Kdf.slow_hash/3` documents that the 32_768 KiB memory floor is a
  start-time bound on a declared set which the primitive does not re-check,
  and lists what it does check.

## [0.3.0] - 2026-09-12

### Added

- `Encryptor.Provider.Kms` answers a selector with an AWS KMS key, so a vault
  can encrypt under keys AWS holds and never exports: the data key is
  generated inside KMS, nothing is stored, and no call site changes.
- `Encryptor.Key.Kms` descriptors build the engine's `AwsKms` and `AwsKmsMrk`
  keyrings, which is the mapping that was reserved when the descriptor set was
  closed; a candidate list may hold both descriptor shapes at once, so a
  tenant moves from raw keys to KMS as an ordinary rotation window.
- `Encryptor.Key.Kms` carries the KMS client its keyring is built from, on a
  new `:client` field that defaults to `nil` and is redacted from `inspect/2`.
  A descriptor that reaches the vault without one is
  `{:invalid_key_descriptor, {:missing_client, Encryptor.Key.Kms}}`.
- `Encryptor.Kdf.slow_hash/3` hashes a value with Argon2id and returns 32 raw
  bytes, so a downstream blind index over low-entropy plaintext can be
  pre-hashed before it is keyed.
- Vaults take an optional `:slow_hash` parameter set - `:memory_kib`,
  `:iterations`, `:parallelism`, defaulting to 64 MiB, 3 and 1 - readable
  through `config/0`, so the cost is one operator decision rather than one per
  call site.
- `:argon2_elixir` is an optional dependency: a host whose vaults declare no
  `:slow_hash` carries no NIF, and one that declares it without the dependency
  refuses to start with `{:missing_optional_dependency, :argon2_elixir}`.
- `Encryptor.Provider.GcpKms` wraps a tenant's master key through GCP Cloud
  KMS, so a host can run per-tenant keys against GCP with no engine change and
  byte-compatible application ciphertext.
- `c:Encryptor.Provider.provision/2`, an optional callback, and
  `MyApp.Vault.provision/1`, which creates a selector's key material through
  the vault's provider and returns the row a store needs.
- `Encryptor.Vault.suspend/2` and `Encryptor.Vault.reinstate/2` make a
  selector's data unreadable and intact - every entry point answers
  `{:key_unavailable, selector}` while the key store keeps its rows - so
  offboarding a tenant provisionally no longer means running the irreversible
  crypto-shred. The refusal is immediate on a warm cache, node-local, and
  lost when the vault restarts.

### Changed

- Dropping a key from what a provider answers is a crypto-shred only on the
  raw-material path. On the KMS path the key material is in AWS, so the shred
  is `ScheduleKeyDeletion` on the key and is not complete until the pending
  window elapses; `Encryptor.Provider.Kms` carries the per-shape table.
- The shared conformance suite reads a candidate's version identity per shape
  - the name on a raw-AES descriptor, the key ARN on a KMS one - and expects
  the keyring that shape maps to. Every raw-AES provider passes it unchanged;
  `assert_distinct_names/1` keeps its name.
- A KMS-backed vault has no two-level envelope, so `derive/3` refuses its
  descriptors with `{:invalid_key_descriptor, :not_derivable}` and
  `provision/2` answers `{:not_provisionable, Encryptor.Provider.Kms}`.
- The AWS client stack stays the host's: `Encryptor.Provider.Kms` declares no
  AWS dependency, and a vault configured with `:region` but without
  `:ex_aws_kms` refuses to start with
  `{:missing_optional_dependency, :ex_aws_kms}`.

## [0.2.0] - 2026-08-28

### Added

- `use Encryptor.Vault, otp_app: :my_app` defines a vault: a supervised module
  that is the host's entire surface. It captures the `:otp_app` and the module
  name and nothing else, and generates `child_spec/1`, `start_link/1`,
  `stop/0`, `config/0` and `started?/0`.
- Starting a vault starts a supervisor whose children are the process that
  owns the frozen configuration, the materials cache when caching is
  configured on, and the key provider when its module exports `child_spec/1`.
  A vault configured with `cache: false` still starts, because a provider may
  need supervision even when the cache does not exist.
- Two vaults never share a cache process. The pair `{otp_app, vault_module}`
  is the whole configuration key, so one vault's bounds never apply to
  another vault's materials.
- Stopping a vault erases its frozen configuration, so a later call answers
  `{:vault_not_started, vault}` rather than reading the configuration of a
  vault that is gone.
- A vault that is not running is a typed error, never an exit raised from
  inside a library: `Encryptor.Vault.ready/2` checks the vault and its
  provider before any operation and returns `{:vault_not_started, vault}` or
  `{:provider_not_started, module}`. Both are checks, not rescues.
- A configuration the vault refuses is an `{:error, %Encryptor.Error{}}` from
  `start_link/1`, resolved before the supervisor process exists, rather than
  a started vault that fails at its first encrypt.
- `Encryptor.Vault.Config` resolves a vault's configuration once, at start,
  through the five-layer precedence chain - package defaults, `use` options,
  application environment, `start_link/1` options, the optional `init/1`
  callback - and freezes it in `:persistent_term`, so per-call reads are
  lock-free.
- Key material passed to `use Encryptor.Vault` is a compile-time error rather
  than a warning, including a secret nested in a `:provider` option: a secret
  in `use` options is a secret compiled into a `.beam` file.
- Configuration that would weaken the vault is refused at start, not at the
  first encrypt: the legacy commitment policy, a `nil` encrypted-data-key
  limit, an unsupported algorithm suite, a cache with no `max_age`, a
  misspelled cache bound, and a static encryption context that is unbounded
  or uses a reserved key.
- A tenant vault requires its reference subkey and, once a deployment has
  pinned a known-answer value, refuses to start unless the subkey reproduces
  it - the misconfiguration that would otherwise be discovered as fleet-wide,
  corruption-shaped decrypt failures.
- A vault's context profile (`:single` or `:tenant`) is readable at runtime
  through `Encryptor.Vault.Config.fetch/1`. It is start-time state, not
  compile-time: `encryptor_ecto` reads it from the running vault.
- `Encryptor.Provider` is the key-provider behaviour: `encryption_key/2` and
  `decryption_keys/2` required, `init/1` and `child_spec/1` optional. A
  provider answers which key, and the vault alone turns the answer into an
  engine keyring. `Encryptor.Provider.init/2` runs a provider's `init/1`, or
  takes the option list as state for a provider that omits it.
- `Encryptor.Provider.Static` holds one key, or a candidate list of them
  newest first, in configuration. With `keys:`, `encryption_key/2` answers the
  head and `decryption_keys/2` answers the whole list, which is what makes a
  staged root rotation readable mid-pass. Passing both `key:` and `keys:` is
  `{:invalid_config, :provider, :key_and_keys}` at start, and so are two
  entries sharing a name and material that is not 16, 24, or 32 bytes.
- `Encryptor.Provider.Function` wraps a host-supplied pair of closures, so a
  per-tenant vault is reachable without writing a behaviour implementation. It
  validates the answer on the way back: a non-descriptor, an empty candidate
  list, or a refusal outside the closed reason vocabulary becomes
  `{:invalid_key_descriptor, detail}` naming the constraint rather than the
  value.
- `Encryptor.Provider.Conformance` is the shared test suite every adapter is
  held to, in `lib/` so adapters in other packages can run it. It checks that
  the encryption key is the head of the candidate list, that candidate names
  are distinct, that resolution is stable, and that one candidate builds a
  bare `RawAes` while more build a `Multi` with no generator.
- `Encryptor.Key.Aes` and `Encryptor.Key.Kms` are the key descriptors a
  provider returns: the closed, package-owned set that says which key, rather
  than an engine keyring. A host cannot add a member; adding one is a release
  of this package.
- `Encryptor.Key.Aes` redacts `:material` from `inspect/2`, so a wrapping key
  cannot reach a log line, a crash report, or a rendered error through the
  descriptor that carries it.
- A descriptor the vault cannot build a keyring from fails as
  `{:invalid_key_descriptor, detail}`, where the detail names the constraint
  that was violated - a reserved namespace, an unusable namespace or name, an
  unsupported key size, a material length that does not match the declared
  size - and never the value that violated it.
- `Encryptor.Error` is the single error struct every entry point returns and
  every bang variant raises, carrying a stable `:reason` you can match on
  alongside the underlying `:engine` term for logs.
- The reason vocabulary is one closed enumeration, so a `case` over failures
  has a fixed set to match and is extended only by a new decision record.
- Decrypt-side failures that depend on the message all collapse to
  `:decrypt_failed`, so no caller can use the error as a decryption oracle.
- `Encryptor.Context` owns the encryption-context vocabulary: the six canonical
  host-facing keys and the two reserved prefixes are readable through
  `canonical_keys/0` and `reserved_prefixes/0`, rather than repeated as string
  literals across packages.
- `Encryptor.Context.compose/3` merges the four context layers - static
  configuration, the caller's per-call map, the vault's own derived keys, and
  the package-reserved pairs - and refuses rather than silently overriding: a
  caller key that disagrees with configuration is a conflict, a caller key that
  names a reserved prefix or a tenant is refused, and a non-string, empty, or
  non-UTF-8 key or value is refused before the engine is called.
- A composed context is bounded per call at 32 pairs and 4 KiB serialized, the
  bound the engine performs no check of at all.
- `encrypt/2` and `encrypt!/2` on every vault module. A call resolves its
  selector through the provider, maps the descriptor to a keyring, composes
  the encryption context, derives the cache partition id, builds the CMM
  stack and the client, and returns `{:ok, ciphertext}` - the complete
  self-describing engine message and nothing else. The engine also reports
  the header, the context and the suite; the vault does not, because the
  message already carries them authenticated and a second stored copy can
  disagree with it.
- The CMM stack order is fixed and not configurable, because it is a security
  property rather than a style choice: `Default` innermost, the caching CMM in
  the middle when caching is configured, and `RequiredEncryptionContext`
  outermost. Required on the outside runs the presence check before the cache
  is consulted; caching on the outside would skip it for exactly the messages
  that are read often. When the required set is empty the outer wrap is
  skipped.
- Selector typing is enforced before the provider is consulted: a `:tenant`
  vault refuses `:default` and a `:single` vault refuses a string, both as
  `{:invalid_selector, selector}`. An absent `:key` means `:default`, so a
  single-key vault carries no per-call ceremony and a tenant vault refuses a
  call that names no tenant.
- On a `:tenant` vault the encryption context's `tenant_ref` is derived by the
  vault from the `:key` selector, under the configured reference subkey. A
  caller supplying `tenant_ref` or `tenant_id` is refused, so the routing
  argument and the context pair are incapable of disagreeing.
- The cache partition id is derived from the same selector that chose the key,
  so one merchant's data key cannot be served from another merchant's cache
  lookup.
- A provider's `init/1` now runs once, at vault start, and what it returns is
  frozen as the configuration's `:provider_state` - the state every later
  resolution callback is handed. A provider that cannot configure itself is a
  vault that does not start, rather than a vault that fails at its first
  encrypt.
- `decrypt/2` and `decrypt!/2` on every vault module. A call resolves its
  selector through the provider's `decryption_keys/2` callback, builds one
  keyring from the whole candidate list - a plain raw-AES keyring for a single
  candidate, a multi-keyring walked in order for more, which is what lets a
  message written before a rotation still open - composes the reproduced
  encryption context, and returns `{:ok, plaintext}` and nothing else. The
  engine also reports the header, the verified context and the suite; a caller
  that wants the context reads `Encryptor.Message.describe/1`, which is honest
  about being an unverified claim.
- The vault compares the reproduced encryption context against the message's
  own **itself**, above the engine, before any decryption is attempted. For
  every key present in both, the values must agree; a disagreement is
  `:decrypt_failed` and the engine is never called. This is not a duplicate of
  the engine's check. The engine's lives below its materials cache, and the
  decryption cache id is derived from the message's stored context rather than
  the reader's claim, so a warm cache serves a legitimate first read's
  materials to a reader claiming a different tenant, table or column. Comparing
  above the cache is what makes anti-substitution a property of this package
  rather than one inherited from the engine: it holds on the first read of a
  row and on the thousandth alike, with caching on or off.
- The reader's cryptographic materials manager stack is the writer's, built by
  the same code. The engine mixes the required subset of the context into the
  header's additional authenticated data, so a reader that does not know which
  keys the writer required fails header authentication rather than a context
  comparison.
- `rekey/2` and `rekey!/2` on a generated vault, and `Encryptor.Vault.rekey/3`
  behind them: one message, decrypted with whatever its own encrypted data keys
  resolve to and re-encrypted under the vault's currently resolved materials,
  with its encryption context preserved byte for byte. This is the last entry
  point of the vault surface, and it completes it.
- The encryption context a rekey writes comes from the message's own header,
  not from the caller, because a rekey caller holds a ciphertext and not a row.
  `:encryption_context` is therefore not an option: passing one is
  `{:reserved_context_key, key}`, since the only correct value is the one
  already in the message and accepting a second copy is how a rotation job
  rewrites what a million rows are bound to while believing it is rotating
  keys.
- A rekey is refused when the message's stored context disagrees with the one
  the vault composes from the call's own arguments, through the same comparison
  a read goes through. On a per-tenant vault that is what stops a rekey moving
  a message between tenants.
- A rekey touches no storage and is a pure binary-to-binary function. Its
  canonical caller in this family is the envelope's rewrap; it is available to
  a host that stores ciphertext outside Ecto and wants a key rotation rewritten
  without a migrator, and it is deliberately **not** the downstream migrator's
  tool, which has to stay uniform across a rotation and a change of format,
  algorithm or context.
- Every failure of a rekey is stamped `operation: :rekey`, on both halves: what
  failed is the operation the caller asked for, not the half of it the failure
  landed in. Message-dependent failures collapse to `:decrypt_failed` exactly
  as a read's do.
- `Encryptor.Kdf` derives labelled subkeys with HKDF-SHA256, using `:crypto`
  and nothing else. `derive_subkey/3` is the labelled derivation the key
  hierarchy is built from; `expand/3` is RFC 5869 HKDF-Expand underneath it,
  checked against the RFC's three SHA-256 test vectors.
- `Encryptor.Kdf.label/1` is the one place the `"encryptor/v1/"` label prefix
  is written, so a purpose cannot be spelled into an existing label by hand.
  The label space is reserved: a new purpose always takes a new label and
  never reuses one.
- `expand/3` takes its `info` string verbatim, so a consumer that owns a
  purpose-separated key tree can derive within the label it was given.
- `Encryptor.Vault.derive/3`, and a generated `derive/2` on every vault
  module: a consumer names a scope and receives derived key bytes, without the
  key material they were derived from ever being exported to it.
  `encryptor_ecto`'s blind index is the first caller. The scope is
  `{ikm_selector, salt, info, length}`: a label purpose plus the vault's own
  selector, the vault's per-deployment salt, and the caller's own info string
  and output length.
- `Encryptor.Kdf.extract/2`, HKDF-Extract with SHA-256 per RFC 5869
  section 2.2, and `Encryptor.Kdf.salted_subkey/5`, the salted construction
  the new vault surface derives through. Both are covered by the RFC's own
  appendix A vectors.
- `:derivation_salt`, a per-deployment vault configuration value of at least
  32 bytes. It is optional at start and required at derivation, so an existing
  vault starts unchanged and only `derive/3` refuses. Like key material it may
  not be passed to `use Encryptor.Vault` - not because it is secret, but
  because a per-deployment value compiled into a `.beam` is shared by every
  deployment built from that artifact.
- `:derive` joins the `Encryptor.Error` operation vocabulary.
- A vault with caching on now supervises `Encryptor.Vault.CacheRecycler`
  beside its cache. The engine's local cache has no capacity limit, no
  sweeper, and no way for outside code to measure it, so the recycler bounds
  it the only way available: it stops the cache child on the configured
  `:recycle_after` interval and starts it again with a fresh empty table.
  Dropping the whole table is always safe - every entry is derived material
  that can be re-fetched, and the worst outcome is a cold miss.
- `:recycle_after` is in seconds and defaults to `20 * max_age`. A vault
  configured with `cache: false` runs no recycler.
- `Encryptor.Vault.Partition.id/2` derives the fixed-width cache partition id
  a tenant's materials are cached under: 16 bytes of
  `sha256(vault, 0, encoded_selector)`. The width is fixed because the engine
  concatenates the partition id into its cache-id pre-image with no length
  prefix, so a variable width would let two partitions collide on one cache
  id. The id is a cache-key input only: it is never key material and it never
  reaches a message.
- `Encryptor.Vault.recycler_name/1` gives a vault's recycler its registered
  name, derived from the vault module like the cache and supervisor names.
- `Encryptor.Message.describe/1` reads what a message says about itself - the
  stored encryption context, the algorithm suite id, whether the suite commits,
  and the `{provider_id, key_name}` pair of each encrypted data key - with no
  key material, no vault, and no provider.
- `Encryptor.Message.Info` is the struct it returns. Every field is read
  without verifying the header authentication tag, so the value is an
  unverified claim: it is for support tooling and migrations, and never an
  authorization input.
- `Encryptor.Message` is the single place this package reads the engine's
  message layout, so the decrypt-path context check, `rekey/2`, and a rotation
  census all share one parse.
- `Encryptor.Envelope`, the level 1 to level 2 relationship: how a tenant
  master key comes into existence, what protects it at rest, and how it gets
  back into memory. It sits above the vault rather than beside it, because a
  wrapped tenant key is an ordinary `Encryptor` message.
- `Encryptor.Envelope.provision/3` mints a tenant master key: 32 bytes from
  the CSPRNG, generated once and never derived, wrapped under a root vault and
  returned as an `Encryptor.Envelope.WrappedKey`. Storing an independently
  random key rather than deriving one is what makes crypto-shredding honest -
  destroying the wrapping destroys the key, even for the holder of the root.
- The plaintext key exists inside one function body and never appears in a
  return value, a log line, or a struct. There is no function in this package
  that returns a bare tenant master key as a binary; `unwrap/2` hands back an
  `%Encryptor.Key.Aes{}` descriptor, whose material is redacted from
  `inspect/2`.
- `Encryptor.Envelope.WrappedKey`: the six fields a store has to give back -
  the wrapping, the tenant reference, the version, the namespace, the derived
  name, and the key size. This package defines no table, migration, repo, or
  transaction, and no function here takes one.
- The wrapping carries a package-owned encryption context binding it to one
  purpose, one tenant, one version and one namespace. `provision/3` sets it and
  `unwrap/2` requires it, so a wrapping copied between tenants, copied between
  versions, or taken from elsewhere in the application does not unwrap. It is
  not a host option: passing `:encryption_context` to `provision/3` is
  `{:reserved_context_key, key}`.
- `Encryptor.Envelope.unwrap/2` returns the descriptor a key provider returns,
  rebuilt from the row and validated the way the vault validates one, so a row
  whose columns cannot form a descriptor is refused at resolution rather than
  as an encrypted-data-key mismatch on a later read.
- `Encryptor.Envelope.rewrap/2` is root rotation: one wrapping re-encrypted
  under the root vault's current materials, built on `Encryptor.Vault.rekey/2`,
  with every identity column and the whole binding carried across unchanged. It
  is idempotent in effect and never in bytes, so a partial pass is safe to
  resume.
- `Encryptor.Envelope.tenant_ref/2` derives the keyed, stable, public reference
  for a tenant identifier from the reference subkey. It is keyed rather than a
  plain hash because an unkeyed hash of a low-entropy identifier is reversible
  by anyone who can guess the identifier space, and the reference travels in
  the clear in every message header.
- `Encryptor.Envelope.root_subkey/2` and `Encryptor.Envelope.subkey/2` are the
  two labelled derivations, one line each onto `Encryptor.Kdf`. The root's two
  purposes have deliberately different lifetimes, so a routine root rotation
  replaces the wrapping subkey while every stored tenant reference stays valid.
  The label namespace is reserved beyond them: `subkey/2` refuses the root's
  purposes outright, so a tenant-side key can never be derived under a label
  that already means something else.
- A getting-started guide (`guides/getting-started.md`): a single-key vault and
  a per-tenant vault, stood up from nothing. It states where key material is
  allowed to come from (the `init/1` callback, never `use` options and never a
  config file), when to configure the unsigned `0x0478` suite and when to keep
  the signing default, and why `:max_age` is required with no default - it is
  the answer to how long a crypto-shred takes to take effect on a running node.
- The guide requires **two root secrets from day one, holding the same bytes**:
  a pinned reference root that is never rotated, and a wrapping root that
  procedure P1 rotates. A deployment that provisions both at install never has
  to perform P1's copy-the-reference-root step, which is the most
  destructive-looking no-op in the design - generating a fresh value there
  instead of copying changes every tenant reference in the deployment.
- A rotation runbook (`guides/rotation-runbook.md`): the four operator
  procedures - root rotation, tenant key rotation, tenant shred, version retire
  - each with its preconditions, steps, independent verification and rollback,
  plus both blast radius tables. Every step is labelled with whether it is a
  function this package ships or an action on a store it does not own, and
  cache drainage is a step inside each destructive procedure rather than a
  follow-up.
- The runbook carries the two-vocabulary mapping table across `encryptor` and
  `encryptor_ecto`, because the two packages name the three key levels
  differently and an operator reading one runbook against the other's names can
  run a level 2 rotation believing it is a level 1 rotation.
- The runbook states plainly what a crypto-shred does not destroy: **a shred
  destroys plaintext, not attribution**. The tenant pseudonym in every message
  header is permanent, and the holder of the reference subkey can re-identify
  it by guess-and-confirm forever, in every retained backup. Deleting the
  tenant's ciphertext rows is compliance-mandatory wherever tenant attribution
  is itself personal data, and the shred claim must never be stated as full
  erasure.
- Both guides are ExDoc extras, and every code block in them is executed by
  `Encryptor.GuidesTest` against modules transcribed from the printed text.

### Changed

- The selector profile check, the provider call and its failure vocabulary,
  and the four-layer context composition are now shared between the encrypt
  and decrypt paths rather than spelled once per path. A `:tenant` vault that
  refused `:default` on the way in and accepted it on the way out would accept
  a read no write could have produced, and a caller-supplied tenant pair
  refused at encrypt and honoured at decrypt would reopen the second place to
  claim a tenant that routing through `:key` exists to close.
- `Encryptor.Kdf` is no longer expand-only. `"encryptor/v1/root-wrap"` and
  `"encryptor/v1/tenant-ref"` keep the expand-only construction and the RFC
  5869 section 3.3 argument for it; only the new exported tree is salted.
  Nothing derived through the two unsalted trees changes. Records: ADR-0003
  amendment A, proposed 2026-08-28 and not yet accepted [accepted
  2026-09-13].
- `README.md` reports the package as built rather than as a scaffold, links
  both guides, and gives the installation form as a SHA-pinned git dependency.
  The reserved `encryptor 0.1.0` on Hex is a name reservation holding no
  implementation and must not be depended on.
- `README.md` carries a pre-1.0 stability notice at the top: public APIs,
  storage formats, and derivation constants may change between releases
  without a deprecation cycle until 1.0.0, so pin an exact version and read the
  changelog before upgrading.
- `README.md` describes the landed surface - the vault entry points including
  `derive/2`, the provider behaviour and its conformance suite, the envelope,
  `Encryptor.Kdf`, the error vocabulary and the cache recycler - with a
  quickstart that runs, and states plainly what does not exist yet: no
  Argon2id surface, and telemetry proposed but not emitted.
- The installation section names the first real release as `0.2.0`, so a
  reader knows what to move to when the SHA-pinned git dependency is no longer
  needed. The reserved `encryptor 0.1.0` on Hex still holds no implementation.

### Notes

- `:algorithm_suite`, `:commitment_policy`, `:frame_length` and
  `:max_encrypted_data_keys` are deliberately not per-call options. All four
  are configuration, and one place to review them is the point.
- This behaviour depends on the engine storing the full encryption context in
  the message header, which is a deviation from the AWS Encryption SDK
  specification. If the engine is ever corrected to strip required keys from
  the header, `rekey/2` will need the context as an argument, supplied by
  whatever owns the row. `Encryptor.Vault.Rekey` is the one place that
  assumption is made.
- `provision/3` takes a required `:reference_subkey` option. The reference
  derives from the pinned reference root, which a root vault does not hold
  once the two roots have diverged, so the value has to arrive the same way
  `tenant_ref/2` takes it. This is an extension of the originally recorded
  options list, forced by the same amendment that changed `tenant_ref/2`'s
  signature.
- A root vault must be configured with a static, self-contained key provider.
  One configured with a store-backed provider would be a genuine cycle - a
  vault whose provider resolves keys that the vault itself has to unwrap - and
  it would recurse rather than fail cleanly.
- Requiring the binding is the envelope's own check, above the engine and above
  the vault. The vault-side comparison compares only keys present in both the
  stored and the reproduced context, which is right for a host's advisory
  context and wrong for a binding whose absence is the failure.
