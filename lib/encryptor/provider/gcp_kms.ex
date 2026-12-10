defmodule Encryptor.Provider.GcpKms do
  @moduledoc """
  A wrap-provider: the scope master key is wrapped and unwrapped by a GCP
  Cloud KMS `CryptoKey`, and the vault is handed ordinary AES material.

  ADR-0007 decision 1. This is a *material source* in ADR-0002 decision 5's
  sense, exactly as that record classified GCP KMS: it introduces no
  descriptor, no keyring and no engine change. Where ADR-0003 decision 2 wraps
  the scope master key with a root `Encryptor` vault into an engine message,
  this provider wraps it with a GCP `CryptoKey` into a GCP KMS ciphertext.

  | | ADR-0003 root-vault envelope | this provider |
  |---|---|---|
  | what holds the wrapping key | a root `Encryptor` vault | a GCP `CryptoKey` |
  | the stored blob | an AWS ESDK message | a GCP KMS ciphertext |
  | binding | encryption context (ADR-0003 decision 4) | GCP additional authenticated data, same fields |
  | unwrap | `Encryptor.Envelope.unwrap/2`, local | `Decrypt`, one network round trip |
  | application ciphertext | unchanged AWS ESDK message | unchanged AWS ESDK message |

  The last row is the point: two hosts running the two shapes write
  byte-compatible application data and differ only in one small blob per
  scope per version.

  **The wrapping root moves and nothing else does.** The reference subkey of
  ADR-0003 decision 6 stays local and stays configured on the scoped vault
  (ADR-0004 decision 4 as amended), because `scope_ref` is bound into every
  message and every read reproduces it, so it must not depend on a remote
  service that could be unreachable on the read path.

  ## Configuration

      config :my_app, MyApp.ScopedVault,
        provider:
          {Encryptor.Provider.GcpKms,
           project: "myapp-prod",
           location: "us-east1",
           key_ring: "encryptor-scope-keys",
           reference_subkey: {:system, "ENCRYPTOR_REFERENCE_SUBKEY"},
           http_client: MyApp.KmsHttp,
           goth: MyApp.Goth,
           store: &MyApp.ScopeKeys.live/1},
        cache: [max_age: 300]

    * `:project`, `:location`, `:key_ring` - required. The ring exists
      already: this package never creates one (see "What it never does").
    * `:reference_subkey` - required, 32 bytes. ADR-0003 decision 6's
      `"encryptor/v1/scope-ref"` subkey, local and not replaced by GCP.
    * `:http_client` - required. The host's module, described below.
    * `:goth` - required. A running `Goth` server's name, or `{module, name}`
      for any token server exporting `fetch/1` with Goth's return shape.
    * `:store` - required. A one-argument function taking a `scope_ref` and
      answering `{:ok, rows}` newest first, where a row is what
      `c:Encryptor.Provider.provision/2` returned. This package owns no
      storage (ADR-0003 decision 9), so the read is the host's. The answer
      is not trusted to be the scope's: on the read path every row must
      carry the `scope_ref` the provider asked for, and a row naming another
      scope refuses the whole answer with
      `{:invalid_key_descriptor, :invalid_row}` before any `Decrypt`.
    * `:namespace` - the key namespace carried in the binding and in every
      row. Defaults to `"encryptor-scope"`, ADR-0003 decision 5's default
      as ADR-0009 Amendment A respells it (A1 row 5).
    * `:protection_level` - `:software` (default) or `:hsm`. A configuration
      change, never a code change.
    * `:key_id_prefix` - defaults to `"s-"` (ADR-0009 Amendment A, A1
      row 8).
    * `:key_id_fun` - a one-argument escape hatch replacing the derivation
      below, with the same warning `Encryptor.Provider.Function` carries:
      everything the derivation guarantees becomes the host's obligation.
    * `:timeout` - per call, milliseconds, default `5_000`. This is the bound
      ADR-0002's roadmap line asked for on a provider that does network I/O.
    * `:unwrap_cache` - absent by default. `[name: name]`, and optionally
      `clock:`, names a running `Encryptor.Provider.GcpKms.UnwrapCache`; see
      "The unwrap cache" below.

  ### The HTTP client contract

  The configured module must export `request/5`:

      request(:post, url, headers, body, opts) ::
        {:ok, %{status: non_neg_integer(), body: binary()}} | {:error, term()}

  where `headers` is a list of `{name, value}` string pairs and `opts` carries
  `:timeout`. It is a five-line wrapper over whichever client the host already
  runs, which is the point: ADR-0007 decision 9 refuses to pick between
  `finch`, `req` and `hackney` on a host's behalf. Absence of either module at
  start is `{:missing_optional_dependency, module}`, checked at start and not
  at first use, so a misconfigured deploy fails to boot rather than failing on
  a customer's first write.

  ## The `CryptoKey` id

  ADR-0007 decision 4. The id is an unkeyed, collision-free derivation of the
  selector and never the selector itself - a GCP resource name is visible in
  IAM policies, audit logs and every client error, and a raw scope identifier
  there discloses the host's scope list:

      key_id = prefix <> Base.encode32(
        :crypto.hash(:sha256, [namespace, 0, selector]),
        case: :lower, padding: false
      )

  The full digest, never truncated, because an undeletable resource that
  collides is unrecoverable. Base32 lower-case because the GCP id charset
  excludes `=` and base32 survives copy-paste and case-folding search. It is
  deliberately *not* ADR-0003 decision 5's keyed `scope_ref`: a keyed id
  would rename every scope's key on a root rotation, and GCP keys cannot be
  renamed or deleted.

  ## Provisioning

  `c:Encryptor.Provider.provision/2`, reached through the vault as
  `MyApp.ScopedVault.provision(scope.id)`, creates the scope's `CryptoKey`,
  generates 32 bytes, wraps them, and returns everything a store needs -
  keyed by `scope_ref`, with the raw selector nowhere in it, and without the
  plaintext.

  **It refuses a scope that already has a row.** This provider mints at
  version 1 only, so a store answering any row for the scope's `scope_ref`
  means the name a provision would mint is already in use, and minting new
  bytes under it is refused with `{:key_name_in_use, selector}` before
  anything is created or minted (ADR-0001 Amendment C). A store that cannot
  answer is `{:key_unavailable, selector}`; a store answering
  `{:invalid_key_descriptor, detail}` is passed through as it is on the read
  path, since a store's descriptor refusal is the store's word; one answering
  `{:unknown_key, _}` or no rows lets the provision proceed.

  What it cannot see is a name used before and since deleted. A whole-scope
  shred deletes the scope's rows, and `ALREADY_EXISTS` on the create is
  success (ADR-0007 decision 6), so a provision after the store delete mints
  version 1 again. Destroying every `CryptoKeyVersion` (ADR-0005 P3 step 2a)
  makes that provision's `Encrypt` fail, answered as
  `{:key_unavailable, selector}`; without it, refusing the name is the
  host's store's to do, by remembering the versions it has shredded. The
  vault's cache partitions carry a fingerprint of the key material either
  way, so a name minted again over new bytes never shares a cache entry with
  the old ones.

  **It is not safe to call concurrently for one selector, and this package
  does not make it so.** Two concurrent calls both pass the create step and
  both mint fresh material at the same version; whichever row loses the store
  write leaves anything encrypted under the winner unreadable. This is the
  race ADR-0003 open question 1 owns. Single-flight is the host's onboarding
  transaction, or a unique index on `(scope_ref, version)` in the store.

  **Resolution never provisions.** `c:Encryptor.Provider.encryption_key/2` and
  `c:Encryptor.Provider.decryption_keys/2` never call `provision/2`, never
  call `CreateCryptoKey`, and answer a selector with no rows with
  `{:unknown_key, selector}` (ADR-0003 decision 8). There is no path from a
  read to a create, which matters more here than it did before: a typo'd
  scope identifier that reaches `provision/2` mints a GCP `CryptoKey` that
  will exist for the life of the project.

  ## What it never does

    * **Never `CreateKeyRing`.** A key ring cannot be deleted. A package that
      created one would permanently enlarge a host's GCP project from inside
      a library call. The ring is the operator's Terraform, once per
      environment - and it is a destroy-time hazard there, not a create-time
      one: `google_kms_key_ring` accepts a destroy and removes only the state
      entry, so a re-apply hits `ALREADY_EXISTS` on a resource no destroy can
      clear. `prevent_destroy`, or keeping the ring out of the application's
      state entirely, is the mitigation.
    * **Never any IAM write.** The service account needs
      `cloudkms.cryptoKeyVersions.useToEncrypt` and `useToDecrypt` on the
      ring, plus `cloudkms.cryptoKeys.create` if it mints. Granting itself
      those is a privilege-escalation surface with no upside; a deployment
      whose IAM is wrong fails loudly at the first call.
    * **Never an automatic rotation schedule.** GCP's automatic rotation moves
      the primary version and leaves existing ciphertexts decryptable under
      their original version, so it accumulates live versions nobody is
      tracking - which is not what ADR-0005's runbook means by a rotation with
      a verifiable end.

  ## What a failed `Decrypt` answers

  ADR-0007 Amendment B. `c:Encryptor.Provider.encryption_key/2` and
  `c:Encryptor.Provider.decryption_keys/2` unwrap through the same `Decrypt`
  call, so they answer a failed one the same way:

  | the `Decrypt` call | reason |
  |---|---|
  | HTTP 400 or 404 | `{:invalid_key_descriptor, {:kms_refused, status}}` |
  | HTTP 403, 429, 5xx or any other status | `{:key_unavailable, selector}` |
  | the transport failed, or no token could be had | `{:key_unavailable, selector}` |
  | a response that is not a usable answer | `{:key_unavailable, selector}` |

  A 400 is what Cloud KMS answers when the additional authenticated data does
  not match the wrapping, which is a row moved between scopes or versions; a
  404 is a key or version that is not there. Retrying either changes nothing,
  so neither is reported as the term a caller retries. The status that a
  `CryptoKeyVersion` an operator has disabled answers `Decrypt` with is not
  documented; if it is a 400, it lands in the refused descriptors above.

  A 403, an IAM denial, stays `{:key_unavailable, selector}`: a revoked IAM
  binding is the provider-level suspension of ADR-0005 Amendment A, and a
  suspension answers that term at either locus.

  `Encryptor.Error`'s message renders only the family, "the provider returned
  a key descriptor this vault cannot use", because the detail of an
  `{:invalid_key_descriptor, detail}` is never rendered. The status is in the
  reason's detail and in the error's `:reason` field, where a `case` or a log
  line that inspects the reason reads it.

  `c:Encryptor.Provider.provision/2` is not covered by this table: a failed
  store read, `CreateCryptoKey` or `Encrypt` there answers
  `{:key_unavailable, selector}` whatever the status, and a scope the store
  already holds a row for answers `{:key_name_in_use, selector}`.

  ## The unwrap cache

  ADR-0012. Without the `:unwrap_cache` option this provider makes one
  `Decrypt` per row on every call, and nothing below applies. With it, the
  provider consults a bounded, per-node cache of unwrapped scope keys before
  each `Decrypt`, so a second resolution of one scope key version inside the
  cache's `max_age` makes no `Decrypt`:

      unwrap_cache: [name: MyApp.UnwrapCache]

  The host starts `Encryptor.Provider.GcpKms.UnwrapCache` under that name,
  ahead of the vault, with both of its bounds; that module's documentation
  says how, what a key's residency in node memory is, and the crash-dump
  obligation a host takes on with it. `clock:`, a zero-arity function
  returning integer milliseconds, defaults to
  `System.monotonic_time(:millisecond)`. Any other key in the option is
  refused: the bounds belong to the cache process. `init/1` does not need the
  process to be running.

  The lookup comes after the store read and after every row is checked
  against the selector's own `scope_ref`, so a row another scope's store
  answer carries is refused before any cache step, and a row the store no
  longer answers is never looked up. An entry is keyed on the row's
  `scope_ref`, `version` and `namespace`, the full `CryptoKey` resource name
  and a SHA-256 of the row's wrapped bytes: a hit means Cloud KMS answered a
  `Decrypt` for that exact request within `max_age`, and a new version or a
  re-wrapped row is a miss. A failed `Decrypt` is never stored and answers
  as the table above says.

  With the option set and the cache process not running, or with a clock
  that answers anything but an integer, resolution calls `Decrypt` as it
  does without the option, stores nothing, and emits
  `[:encryptor, :unwrap_cache, :bypassed]`.

  A destroyed `CryptoKeyVersion` whose row is still in the store keeps being
  served from a fresh entry until the entry passes `max_age` or is cleared,
  because a hit does not ask Cloud KMS (ADR-0012 decision 10). The clear is
  `Encryptor.Provider.GcpKms.UnwrapCache.clear/2` on one node and
  `Encryptor.Provider.GcpKms.UnwrapCache.clear_cluster/3` across nodes.

  ## Two vocabularies of "version"

  ADR-0007 decision 7. Conflating them is the failure this table exists to
  prevent:

  | | scope master key version | GCP `CryptoKeyVersion` |
  |---|---|---|
  | what it is | ADR-0003's `version`, one per minting of 32 fresh bytes | GCP's version of the wrapping key |
  | where it lives | the host's store, and the AAD | GCP |
  | rotating it | ADR-0005 R2, level 2: re-encrypt every ciphertext for the scope | ADR-0005 R1, level 1: re-encrypt one blob per scope per live version |
  | cost | a walk over user tables | a walk over the key store |
  | who walks | `encryptor_ecto` / the host | the key store's package |
  | destroying it | deletes one wrapping (ADR-0005 P4) | `DestroyCryptoKeyVersion` |

  They rotate on their own schedules and neither implies the other. An
  operator who reads "rotate the key" and rotates the GCP `CryptoKeyVersion`
  has done a level-1 rotation that touches no application data; one who mints
  a new scope master key version has committed to a level-2 re-encrypt.

  ## The shred, and why it is not a function here

  ADR-0007 decision 8. Destroying every `CryptoKeyVersion` of a scope's
  `CryptoKey` renders every wrapping of that scope's master key
  undecryptable **including every backup copy of the store**, because the
  wrapping key is not in the backup. That is ADR-0005 P3 step 2a, and it runs
  as the operator's own call against `projects/<project>/locations/<location>/
  keyRings/<ring>/cryptoKeys/s-<digest>/cryptoKeyVersions/<n>`, once per live
  version:

      gcloud kms keys versions destroy <n> \\
        --location <location> --keyring <ring> --key s-<digest>

  This package ships no verb for it, for the reason ADR-0005 decision 10
  declined to ship `shred/2`: the key store is not this package's, so the
  store delete is not a call it makes, and the destroy is still a call the
  host's runbook makes. ADR-0007 open question 5 leaves whether it should
  ever offer one open.

  The store delete, P3 steps 2 and 3, is a separate call. A host that keeps
  its key rows in `encryptor_ecto`'s Repo key store makes it through that
  package's `Encryptor.Ecto.KeyStore.shred/3` (`version: :all`), which deletes
  the scope's rows from the store the vault reads and, by default, returns
  only once the vault's cache can no longer serve them. It does not touch
  GCP: step 2a's destroy stays the host's, beside it in the same runbook. A
  host with any other store still deletes the rows itself.

  Two things the destroy does not do. **It is not full erasure**: the scope's
  permanent pseudonym, the `scope_ref`, sits in every message header and
  every retained backup, so P3 step 4's row deletion stays as
  compliance-mandatory as ADR-0005 made it. And **the scheduled destruction
  window is a delay, not a reprieve to design around**: a version is
  `DESTROY_SCHEDULED` for the `CryptoKey`'s `destroyScheduledDuration`, and
  restoring it works during that window. The field is immutable and set only
  when the key is created; `provision/2` sets none, so a key it creates takes
  the Cloud KMS default, 30 days. The window exists; do not rely on it.

  Records: ADR-0007 decisions 1 through 10 and Amendment B; ADR-0001
  Amendment C; ADR-0002
  decisions 1, 5 and 6;
  ADR-0003 decisions 1, 4, 5, 6 and 8; ADR-0004 decisions 3, 4 and 7;
  ADR-0005 decision 10 and procedure P3; ADR-0012, proposed, for the unwrap
  cache.
  """

  @behaviour Encryptor.Provider

  alias Encryptor.Envelope
  alias Encryptor.Key.Aes
  alias Encryptor.Provider
  alias Encryptor.Provider.GcpKms.Aad
  alias Encryptor.Provider.GcpKms.Api
  alias Encryptor.Provider.GcpKms.UnwrapCache
  alias Encryptor.Telemetry
  alias Encryptor.Vault.Reference

  # ADR-0003 decision 1: 32 bytes from the CSPRNG.
  @material_bytes 32
  @bits 256

  # ADR-0007's worked example mints at version 1. A later version is a
  # level-2 rotation (decision 7), which is a procedure over the store rather
  # than a second call to this one.
  @mint_version 1

  # A second spelling of `Encryptor.Envelope`'s default namespace. It is a
  # pinned v2 wire constant: it is bound into every wrapping's AAD and
  # carried by every descriptor (ADR-0009 Amendment A, A1 row 5).
  @default_namespace "encryptor-scope"
  # The start of every default `CryptoKey` id, a pinned v2 constant
  # (ADR-0009 Amendment A, A1 row 8). With the namespace above it names
  # every default key, and a `CryptoKey` can be neither renamed nor deleted.
  @default_prefix "s-"
  @default_timeout 5_000

  # ADR-0007 Amendment B: the `Decrypt` statuses answered as a refusal.
  @refused_statuses [400, 404]

  @required [:project, :location, :key_ring, :reference_subkey, :http_client, :goth, :store]
  @reference_subkey_bytes 32

  @typedoc "The frozen state: every option resolved and checked at start."
  @type state :: %{
          project: String.t(),
          location: String.t(),
          key_ring: String.t(),
          reference_subkey: binary(),
          http_client: module(),
          goth: term(),
          store: (String.t() -> {:ok, [Provider.provisioned()]} | {:error, term()}),
          namespace: String.t(),
          protection_level: :software | :hsm,
          key_id_prefix: String.t(),
          key_id_fun: (Provider.selector() -> String.t()) | nil,
          timeout: pos_integer(),
          unwrap_cache: nil | %{name: atom(), clock: (-> integer())}
        }

  @doc """
  Resolves and checks every option, once, at vault start.

  The transport modules are checked for presence here rather than at first
  use, which is ADR-0002 decision 5's at-start principle: a misconfigured
  deploy fails to boot rather than failing on a customer's first write.
  """
  @impl Provider
  @spec init(keyword()) :: {:ok, state()} | {:error, Encryptor.Error.reason()}
  def init(opts) when is_list(opts) do
    with :ok <- required(opts),
         :ok <- reference_subkey(opts),
         :ok <- store_fun(opts),
         :ok <- loaded(Keyword.fetch!(opts, :http_client), :request, 5),
         :ok <- token_server(Keyword.fetch!(opts, :goth)),
         {:ok, protection_level} <- protection_level(opts),
         {:ok, key_id_fun} <- key_id_fun(opts),
         {:ok, unwrap_cache} <- unwrap_cache(opts) do
      {:ok,
       %{
         project: Keyword.fetch!(opts, :project),
         location: Keyword.fetch!(opts, :location),
         key_ring: Keyword.fetch!(opts, :key_ring),
         reference_subkey: Keyword.fetch!(opts, :reference_subkey),
         http_client: Keyword.fetch!(opts, :http_client),
         goth: Keyword.fetch!(opts, :goth),
         store: Keyword.fetch!(opts, :store),
         namespace: Keyword.get(opts, :namespace, @default_namespace),
         protection_level: protection_level,
         key_id_prefix: Keyword.get(opts, :key_id_prefix, @default_prefix),
         key_id_fun: key_id_fun,
         timeout: Keyword.get(opts, :timeout, @default_timeout),
         unwrap_cache: unwrap_cache
       }}
    end
  end

  @doc """
  The scope's current master key, unwrapped through GCP `Decrypt`.

  The store's newest row, decrypted under the binding rebuilt from that row's
  own `scope_ref`, `version` and `namespace`. A row moved between scopes or
  versions fails closed here rather than unwrapping silently, which is the
  property ADR-0003 decision 4 bought with the encryption context and
  ADR-0007 decision 5 carries into GCP's byte-string AAD. A row that is
  another scope's whole row, its own binding intact, would unwrap under that
  binding, so every row in the store's answer, the older ones included, has
  its `scope_ref` checked against the selector's own before any `Decrypt`,
  and a mismatch answers `{:invalid_key_descriptor, :invalid_row}`. The
  check is the same on `c:Encryptor.Provider.decryption_keys/2`.
  """
  @impl Provider
  @spec encryption_key(state(), Provider.selector()) ::
          {:ok, Aes.t()} | {:error, Provider.reason()}
  def encryption_key(state, selector) do
    with {:ok, [row | _older]} <- rows(state, selector) do
      unwrap(state, row, selector)
    end
  end

  @doc """
  Every live master key for the scope, newest first.

  Without the `:unwrap_cache` option, one `Decrypt` per row, on every call.
  The vault's materials cache sits in front of the CMM rather than in front
  of the provider, so it does not reduce that count, whatever its `max_age`
  is set to (ADR-0002 Amendment A's A1, ADR-0007 Amendment A's A1). The
  provider's own unwrap cache does: with it set and running, a row whose
  scope key version was unwrapped within the cache's `max_age` makes no
  `Decrypt` ("The unwrap cache" above, ADR-0012). The store is read, and
  every row checked, on every call either way.
  """
  @impl Provider
  @spec decryption_keys(state(), Provider.selector()) ::
          {:ok, [Aes.t(), ...]} | {:error, Provider.reason()}
  def decryption_keys(state, selector) do
    with {:ok, rows} <- rows(state, selector) do
      unwrap_all(state, rows, selector)
    end
  end

  @doc """
  Creates this scope's `CryptoKey`, then mints and wraps its master key.

  ADR-0007 decisions 3 and 6, in order: `CreateCryptoKey` with the derived id,
  `ENCRYPT_DECRYPT` and no rotation schedule; 32 bytes from the CSPRNG;
  `Encrypt` under the four-field AAD; the row. Before any of it, the store is
  read, and a scope it already holds a row for is refused with
  `{:key_name_in_use, selector}` ("Provisioning" above). `ALREADY_EXISTS` on the create
  is success for that step - the id is a pure function of the selector, so an
  existing key is always *this* scope's - which is what makes a provision
  that half-succeeded retryable.

  The plaintext's whole lifetime is one function body. It is never returned,
  never logged and never put in the row.

  Not to be confused with `Encryptor.Envelope.provision/3`, which wraps under
  a root vault and takes a vault module as its first argument.
  """
  @impl Provider
  @spec provision(state(), Provider.selector()) ::
          {:ok, Provider.provisioned()} | {:error, Provider.reason()}
  def provision(state, selector) when is_binary(selector) and selector != "" do
    scope_ref = Reference.derive(state.reference_subkey, selector)
    key_id = key_id(state, selector)

    with :ok <- unused(state, scope_ref, selector) do
      case Api.create_crypto_key(state, key_id) do
        {:ok, _created_or_existing} -> mint(state, scope_ref, key_id, selector)
        {:error, _failure} -> {:error, {:key_unavailable, selector}}
      end
    end
  end

  def provision(_state, selector), do: {:error, {:unknown_key, selector}}

  # ADR-0001 Amendment C's refusal, where this provider can see the name in
  # use: any stored row for the scope, since every row this provider writes
  # is the version-1 name `mint/4` would write again. The rows are not
  # validated here - a row of any shape is a scope already provisioned - and
  # the store's own failure term is never carried, except its own descriptor
  # refusal, which passes through as the read path passes it.
  @spec unused(state(), String.t(), Provider.selector()) :: :ok | {:error, Provider.reason()}
  defp unused(state, scope_ref, selector) do
    case state.store.(scope_ref) do
      {:ok, []} -> :ok
      {:ok, [_ | _]} -> {:error, {:key_name_in_use, selector}}
      {:error, {:unknown_key, _key}} -> :ok
      {:error, {:invalid_key_descriptor, _detail} = refusal} -> {:error, refusal}
      _unanswered -> {:error, {:key_unavailable, selector}}
    end
  end

  # The plaintext exists here and nowhere else.
  @spec mint(state(), String.t(), String.t(), Provider.selector()) ::
          {:ok, Provider.provisioned()} | {:error, Provider.reason()}
  defp mint(state, scope_ref, key_id, selector) do
    material = :crypto.strong_rand_bytes(@material_bytes)
    aad = aad(scope_ref, @mint_version, state.namespace)

    case Api.encrypt(state, key_id, material, aad) do
      {:ok, wrapped} ->
        {:ok,
         %{
           scope_ref: scope_ref,
           version: @mint_version,
           namespace: state.namespace,
           name: Envelope.key_name(scope_ref, @mint_version),
           bits: @bits,
           wrapped: wrapped,
           key_id: key_id
         }}

      {:error, _failure} ->
        {:error, {:key_unavailable, selector}}
    end
  end

  @doc """
  The GCP resource name of a scope's `CryptoKey`, for an operator's runbook.

  Pure, and it calls nothing: ADR-0007 decision 8 leaves
  `DestroyCryptoKeyVersion` to the host's runbook, so what this package owes
  an operator running ADR-0005 P3 step 2a is the name to run it against:

      projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/s-<digest>

  """
  @spec crypto_key_name(state(), Provider.selector()) :: String.t()
  def crypto_key_name(state, selector) when is_binary(selector),
    do: Api.key_name(state, key_id(state, selector))

  # ADR-0007 decision 4.
  @spec key_id(state(), Provider.selector()) :: String.t()
  defp key_id(%{key_id_fun: fun}, selector) when is_function(fun, 1), do: fun.(selector)

  defp key_id(state, selector) do
    digest = :crypto.hash(:sha256, [state.namespace, 0, encoded(selector)])

    state.key_id_prefix <> Base.encode32(digest, case: :lower, padding: false)
  end

  # ADR-0004 decision 3 narrowed the selector to a `String.t()` on a `:scoped`
  # vault, so the encoding is the identity on every selector this provider can
  # see. It is spelled out anyway: the value must be byte-stable for the life
  # of a resource that cannot be deleted, and "the string" is not a byte
  # specification.
  @spec encoded(Provider.selector()) :: binary()
  defp encoded(selector) when is_binary(selector), do: selector

  @spec aad(String.t(), pos_integer(), String.t()) :: binary()
  defp aad(scope_ref, version, namespace) do
    scope_ref
    |> Envelope.binding(version, namespace)
    |> Aad.encode()
  end

  @spec rows(state(), Provider.selector()) ::
          {:ok, [Provider.provisioned(), ...]} | {:error, Provider.reason()}
  defp rows(state, selector) when is_binary(selector) and selector != "" do
    scope_ref = Reference.derive(state.reference_subkey, selector)

    case state.store.(scope_ref) do
      {:ok, [_first | _rest] = rows} -> validate_rows(rows, scope_ref)
      {:ok, []} -> {:error, {:unknown_key, selector}}
      {:error, reason} -> {:error, translate(reason, selector)}
      other -> {:error, {:invalid_key_descriptor, {:store_off_contract, shape(other)}}}
    end
  end

  defp rows(_state, selector), do: {:error, {:unknown_key, selector}}

  @spec validate_rows([term(), ...], String.t()) ::
          {:ok, [Provider.provisioned(), ...]} | {:error, Provider.reason()}
  defp validate_rows(rows, scope_ref) do
    Enum.reduce_while(rows, {:ok, []}, fn row, {:ok, acc} ->
      case validate_row(row, scope_ref) do
        :ok -> {:cont, {:ok, [row | acc]}}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
    |> case do
      {:ok, reversed} -> {:ok, Enum.reverse(reversed)}
      {:error, reason} -> {:error, reason}
    end
  end

  # Every field a row must carry to rebuild both the binding and the
  # descriptor. The detail names the field and never its value: a hand-edited
  # row can hold anything at all in any column.
  #
  # `bits` is matched against the one width this provider provisions rather
  # than the three the engine's raw keyrings accept: ADR-0007 decision 6 fixes
  # `Encryptor.Provider.provisioned/0` at `bits: 256`, so a row claiming
  # another width is a row this provider never wrote, and accepting it would
  # surface as a material-size failure one call later instead of as the
  # refused row it is.
  #
  # `scope_ref` must be the reference the selector derives, matched by the
  # repeated variable in the head. The binding is rebuilt from the row's own
  # fields, so another scope's whole row would unwrap cleanly under its own
  # binding; without this match the store's filter on the reference would be
  # the only thing standing between a scope and another scope's key.
  @spec validate_row(term(), String.t()) :: :ok | {:error, Provider.reason()}
  defp validate_row(
         %{
           scope_ref: scope_ref,
           version: version,
           namespace: namespace,
           name: name,
           bits: bits,
           wrapped: wrapped,
           key_id: key_id
         },
         scope_ref
       )
       when is_binary(scope_ref) and is_integer(version) and version > 0 and
              is_binary(namespace) and is_binary(name) and bits == @bits and
              is_binary(wrapped) and is_binary(key_id),
       do: :ok

  defp validate_row(%{}, _scope_ref), do: {:error, {:invalid_key_descriptor, :invalid_row}}

  defp validate_row(other, _scope_ref),
    do: {:error, {:invalid_key_descriptor, {:not_a_row, shape(other)}}}

  @spec unwrap_all(state(), [Provider.provisioned(), ...], Provider.selector()) ::
          {:ok, [Aes.t(), ...]} | {:error, Provider.reason()}
  defp unwrap_all(state, rows, selector) do
    Enum.reduce_while(rows, {:ok, []}, fn row, {:ok, acc} ->
      case unwrap(state, row, selector) do
        {:ok, descriptor} -> {:cont, {:ok, [descriptor | acc]}}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
    |> case do
      {:ok, reversed} -> {:ok, Enum.reverse(reversed)}
      {:error, reason} -> {:error, reason}
    end
  end

  # Reached only with rows `rows/2` has validated against the selector's own
  # scope_ref, so the cache is never consulted for another scope's row.
  @spec unwrap(state(), Provider.provisioned(), Provider.selector()) ::
          {:ok, Aes.t()} | {:error, Provider.reason()}
  defp unwrap(%{unwrap_cache: nil} = state, row, selector), do: decrypt_row(state, row, selector)

  defp unwrap(%{unwrap_cache: %{name: cache, clock: clock}} = state, row, selector) do
    key = cache_key(state, row)
    now = clock.()

    # A host clock that answers anything but an integer is bypassed, never
    # passed on: fetch/3 would refuse it with a function clause error whose
    # blamed arguments carry the cache key.
    answer = if is_integer(now), do: UnwrapCache.fetch(cache, key, now), else: :bypass

    case answer do
      {:ok, material} ->
        Telemetry.unwrap_cache_hit(cache)
        {:ok, descriptor(row, material)}

      :bypass ->
        Telemetry.unwrap_cache_bypassed(cache)
        decrypt_row(state, row, selector)

      :miss ->
        started = System.monotonic_time()
        result = decrypt_row(state, row, selector)
        duration = System.monotonic_time() - started

        # A failed or wrong-size `Decrypt` stores nothing (ADR-0012 decision 3).
        case result do
          {:ok, %Aes{material: material}} -> UnwrapCache.put(cache, key, material, now)
          {:error, _reason} -> :ok
        end

        Telemetry.unwrap_cache_missed(cache, duration, result)
        result
    end
  end

  # ADR-0012 decision 2: every input of the `Decrypt` request - the binding's
  # three fields, the full resource name and the wrapped bytes - is in the
  # key, so a hit stands for the same request Cloud KMS answered.
  @spec cache_key(state(), Provider.provisioned()) :: UnwrapCache.key()
  defp cache_key(state, row) do
    {row.scope_ref, row.version, row.namespace, Api.key_name(state, row.key_id),
     :crypto.hash(:sha256, row.wrapped)}
  end

  @spec descriptor(Provider.provisioned(), binary()) :: Aes.t()
  defp descriptor(row, material) do
    %Aes{namespace: row.namespace, name: row.name, material: material, bits: row.bits}
  end

  @spec decrypt_row(state(), Provider.provisioned(), Provider.selector()) ::
          {:ok, Aes.t()} | {:error, Provider.reason()}
  defp decrypt_row(state, row, selector) do
    aad = aad(row.scope_ref, row.version, row.namespace)

    case Api.decrypt(state, row.key_id, row.wrapped, aad) do
      {:ok, material} when byte_size(material) * 8 == row.bits ->
        {:ok, descriptor(row, material)}

      {:ok, _wrong_size} ->
        {:error, {:invalid_key_descriptor, :material_size}}

      {:error, failure} ->
        {:error, decrypt_failure(failure, selector)}
    end
  end

  # ADR-0007 Amendment B: the `Decrypt` statuses a retry cannot change - an
  # AAD mismatch (400) and a key or version that is not there (404) - answer
  # the permanent family; everything else, a 403 included, stays the term a
  # caller retries.
  @spec decrypt_failure(Api.failure(), Provider.selector()) :: Provider.reason()
  defp decrypt_failure({:http_status, status}, _selector) when status in @refused_statuses,
    do: {:invalid_key_descriptor, {:kms_refused, status}}

  defp decrypt_failure(_failure, selector), do: {:key_unavailable, selector}

  @spec required(keyword()) :: :ok | {:error, Encryptor.Error.reason()}
  defp required(opts) do
    case Enum.reject(@required, &Keyword.has_key?(opts, &1)) do
      [] -> :ok
      [missing | _rest] -> {:error, {:missing_config, [:provider, missing]}}
    end
  end

  @spec reference_subkey(keyword()) :: :ok | {:error, Encryptor.Error.reason()}
  defp reference_subkey(opts) do
    case Keyword.fetch!(opts, :reference_subkey) do
      subkey when is_binary(subkey) and byte_size(subkey) == @reference_subkey_bytes -> :ok
      _other -> {:error, {:invalid_config, :reference_subkey, :invalid_length}}
    end
  end

  @spec store_fun(keyword()) :: :ok | {:error, Encryptor.Error.reason()}
  defp store_fun(opts) do
    if is_function(Keyword.fetch!(opts, :store), 1) do
      :ok
    else
      {:error, {:invalid_config, :provider, {:not_a_closure, :store}}}
    end
  end

  # ADR-0007 decision 9's at-start check, in the term ADR-0002 decision 5
  # already put in the closed vocabulary.
  @spec loaded(term(), atom(), arity()) :: :ok | {:error, Encryptor.Error.reason()}
  defp loaded(module, function, arity) when is_atom(module) do
    if Code.ensure_loaded?(module) and function_exported?(module, function, arity) do
      :ok
    else
      {:error, {:missing_optional_dependency, module}}
    end
  end

  defp loaded(_other, _function, _arity),
    do: {:error, {:invalid_config, :provider, :http_client}}

  # The module is guarded here rather than left to `loaded/3`, whose own
  # catch-all names `:http_client`: a `{term, name}` pair whose first element
  # is not a module is a bad `:goth`, and the detail an operator reads has to
  # name the option they set.
  @spec token_server(term()) :: :ok | {:error, Encryptor.Error.reason()}
  defp token_server({module, _name}) when is_atom(module), do: loaded(module, :fetch, 1)

  defp token_server(name) when is_atom(name) do
    if Code.ensure_loaded?(Goth), do: :ok, else: {:error, {:missing_optional_dependency, :goth}}
  end

  defp token_server(_other), do: {:error, {:invalid_config, :provider, :goth}}

  @spec protection_level(keyword()) ::
          {:ok, :software | :hsm} | {:error, Encryptor.Error.reason()}
  defp protection_level(opts) do
    case Keyword.get(opts, :protection_level, :software) do
      level when level in [:software, :hsm] -> {:ok, level}
      _other -> {:error, {:invalid_config, :provider, :protection_level}}
    end
  end

  @spec key_id_fun(keyword()) ::
          {:ok, (Provider.selector() -> String.t()) | nil} | {:error, Encryptor.Error.reason()}
  defp key_id_fun(opts) do
    case Keyword.get(opts, :key_id_fun) do
      nil -> {:ok, nil}
      fun when is_function(fun, 1) -> {:ok, fun}
      _other -> {:error, {:invalid_config, :provider, {:not_a_closure, :key_id_fun}}}
    end
  end

  # ADR-0012 decision 6: a name and an optional clock, and nothing else - the
  # bounds belong to the cache process, and a bound silently ignored here
  # would read as set.
  @spec unwrap_cache(keyword()) ::
          {:ok, nil | %{name: atom(), clock: (-> integer())}}
          | {:error, Encryptor.Error.reason()}
  defp unwrap_cache(opts) do
    case Keyword.get(opts, :unwrap_cache) do
      nil -> {:ok, nil}
      cache -> unwrap_cache_option(cache)
    end
  end

  defp unwrap_cache_option(cache) do
    with true <- Keyword.keyword?(cache) and Keyword.keys(cache) -- [:name, :clock] == [],
         {:ok, name} when is_atom(name) and name not in [nil, true, false] <-
           Keyword.fetch(cache, :name) do
      case Keyword.get(cache, :clock, &default_clock/0) do
        clock when is_function(clock, 0) -> {:ok, %{name: name, clock: clock}}
        _other -> {:error, {:invalid_config, :provider, {:not_a_closure, :unwrap_cache_clock}}}
      end
    else
      _invalid -> {:error, {:invalid_config, :provider, :unwrap_cache}}
    end
  end

  defp default_clock, do: System.monotonic_time(:millisecond)

  @spec translate(term(), Provider.selector()) :: Provider.reason()
  defp translate({:unknown_key, _key} = reason, _selector), do: reason
  defp translate({:key_unavailable, _key} = reason, _selector), do: reason
  defp translate({:invalid_key_descriptor, _detail} = reason, _selector), do: reason
  defp translate(_other, selector), do: {:key_unavailable, selector}

  # Enough of an unrecognized term to debug with, and no more.
  @spec shape(term()) :: module() | atom()
  defp shape(%module{}), do: module
  defp shape(term) when is_tuple(term) and tuple_size(term) > 0, do: tag(elem(term, 0))
  defp shape(term) when is_atom(term), do: term
  defp shape(_term), do: :unnameable

  @spec tag(term()) :: atom()
  defp tag(first) when is_atom(first), do: first
  defp tag(_first), do: :unnameable
end
