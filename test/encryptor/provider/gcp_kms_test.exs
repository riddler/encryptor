defmodule Encryptor.Provider.GcpKmsTest do
  @moduledoc """
  ADR-0007: the GCP KMS wrap-provider.

  The conformance suite runs first, against a scope that was provisioned
  through `provision/2` and stored the way a host would store it, so the
  record's whole round trip - create, mint, wrap, store, unwrap - is what the
  shared properties are asserted over rather than a hand-built fixture.

  Every GCP call goes through `Encryptor.GcpKms.Fake`, a real AEAD behind the
  HTTP boundary ADR-0007 decision 9 puts in the host's hands. Nothing here
  reaches a network and nothing here needs a credential.
  """

  use Encryptor.Provider.Conformance

  alias Encryptor.Envelope
  alias Encryptor.GcpKms.CountingKms
  alias Encryptor.GcpKms.DecryptStatusKms
  alias Encryptor.GcpKms.EchoKms
  alias Encryptor.GcpKms.EncryptFailsKms
  alias Encryptor.GcpKms.ExistingKeyKms
  alias Encryptor.GcpKms.FailingToken
  alias Encryptor.GcpKms.FakeToken
  alias Encryptor.GcpKms.ForbiddenKms
  alias Encryptor.GcpKms.ShortKeyKms
  alias Encryptor.GcpKms.UnreachableKms
  alias Encryptor.GcpKmsCase
  alias Encryptor.GcpKmsVaults
  alias Encryptor.Key.Aes
  alias Encryptor.Provider.GcpKms
  alias Encryptor.Provider.GcpKms.Aad
  alias Encryptor.Provider.GcpKms.Api
  alias Encryptor.Provider.GcpKms.UnwrapCache
  alias Encryptor.Vault.Reference

  @selector "scope-42"
  @unknown "scope-99"
  @other "scope-43"

  @impl true
  def provider_case do
    {_state, row} = GcpKmsCase.provisioned(@selector)

    %{
      provider: GcpKms,
      opts: GcpKmsCase.opts(store: store([row])),
      selectors: [@selector],
      unknown: [@unknown]
    }
  end

  describe "init/1" do
    # mutation: drop the `required/1` clause from init/1 - a vault starts with
    # no project and fails at the first call instead.
    test "refuses an option list missing a required key" do
      assert {:error, {:missing_config, [:provider, :project]}} =
               GcpKms.init(Keyword.delete(GcpKmsCase.opts(), :project))

      assert {:error, {:missing_config, [:provider, :store]}} =
               GcpKms.init(Keyword.delete(GcpKmsCase.opts(), :store))
    end

    # mutation: accept any binary as the reference subkey - a 16-byte subkey
    # derives a scope_ref no other deployment can reproduce.
    test "refuses a reference subkey that is not 32 bytes" do
      assert {:error, {:invalid_config, :reference_subkey, :invalid_length}} =
               GcpKms.init(GcpKmsCase.opts(reference_subkey: :binary.copy(<<1>>, 16)))
    end

    # mutation: skip the arity check on :store - a non-closure raises on the
    # first encrypt rather than failing the vault's start.
    test "refuses a store that is not a one-argument closure" do
      assert {:error, {:invalid_config, :provider, {:not_a_closure, :store}}} =
               GcpKms.init(GcpKmsCase.opts(store: :not_a_closure))
    end

    # mutation: drop the `loaded/3` check - a missing HTTP client becomes an
    # UndefinedFunctionError on a customer's first write, which is exactly the
    # at-start principle ADR-0002 decision 5 bought.
    test "refuses an HTTP client that is absent or does not export request/5" do
      assert {:error, {:missing_optional_dependency, Encryptor.NoSuchHttpClient}} =
               GcpKms.init(GcpKmsCase.opts(http_client: Encryptor.NoSuchHttpClient))

      assert {:error, {:missing_optional_dependency, FakeToken}} =
               GcpKms.init(GcpKmsCase.opts(http_client: FakeToken))
    end

    test "refuses an HTTP client that is not a module at all" do
      assert {:error, {:invalid_config, :provider, :http_client}} =
               GcpKms.init(GcpKmsCase.opts(http_client: "MyApp.Finch"))
    end

    # mutation: accept any term as :goth - the token server is resolved at the
    # first call instead, against a name that can never answer.
    test "refuses a token server that is neither a name nor a loaded module" do
      assert {:error, {:invalid_config, :provider, :goth}} =
               GcpKms.init(GcpKmsCase.opts(goth: "MyApp.Goth"))

      assert {:error, {:missing_optional_dependency, Encryptor.NoSuchTokenServer}} =
               GcpKms.init(GcpKmsCase.opts(goth: {Encryptor.NoSuchTokenServer, :name}))
    end

    # mutation: let the `{module, name}` clause take a non-atom module - the
    # term falls through `loaded/3`'s catch-all and the detail names
    # `:http_client`, sending an operator to the option that was fine.
    test "names :goth when the token server tuple's module is not a module" do
      assert {:error, {:invalid_config, :provider, :goth}} =
               GcpKms.init(GcpKmsCase.opts(goth: {"MyApp.Goth", :name}))
    end

    test "accepts a bare Goth server name when goth is available" do
      assert {:ok, %{goth: MyApp.Goth}} = GcpKms.init(GcpKmsCase.opts(goth: MyApp.Goth))
    end

    # mutation: default an unknown protection level to :software - a host
    # asking for HSM silently gets software keys.
    test "refuses a protection level outside the two GCP offers" do
      assert {:error, {:invalid_config, :provider, :protection_level}} =
               GcpKms.init(GcpKmsCase.opts(protection_level: :hardware))
    end

    test "refuses a key_id_fun that is not a one-argument closure" do
      assert {:error, {:invalid_config, :provider, {:not_a_closure, :key_id_fun}}} =
               GcpKms.init(GcpKmsCase.opts(key_id_fun: fn -> "s-x" end))
    end

    # mutation: change a default - the namespace default is ADR-0003 decision
    # 5's and the prefix and timeout are ADR-0007 decision 4's and 10's.
    # ADR-0009 Amendment A, A1 rows 5 and 8 (v2 `"encryptor-scope"`, `"s-"`):
    # respelled the provider's @default_namespace to "encryptor-tenant" - red;
    # respelled @default_prefix to "t-" - red.
    test "defaults the namespace, the id prefix, the protection level and the timeout" do
      assert {:ok, state} = GcpKms.init(GcpKmsCase.opts())

      assert state.namespace == "encryptor-scope"
      assert state.key_id_prefix == "s-"
      assert state.protection_level == :software
      assert state.timeout == 5_000
      assert state.key_id_fun == nil
    end
  end

  describe "the CryptoKey id (ADR-0007 decision 4)" do
    # mutation: truncate the digest, or drop the zero separator - an
    # undeletable resource that collides is unrecoverable, and an unseparated
    # pre-image lets two (namespace, selector) pairs produce one id.
    test "is the prefixed, untruncated base32 digest of the namespace and the selector" do
      state = GcpKmsCase.state()

      expected =
        "s-" <>
          Base.encode32(:crypto.hash(:sha256, ["encryptor-scope", 0, @selector]),
            case: :lower,
            padding: false
          )

      assert GcpKms.crypto_key_name(state, @selector) ==
               "projects/myapp-test/locations/us-east1/keyRings/scope-keys/cryptoKeys/" <>
                 expected
    end

    # ADR-0009 Amendment A, A1 rows 5 and 8 together: the default id under
    # the v2 namespace and prefix, written as bytes rather than recomputed,
    # recorded once from this build. sabotage: respelled the provider's
    # @default_namespace to "encryptor-tenant" - red; respelled
    # @default_prefix to "t-" - red.
    test "is, under the v2 defaults, the recorded id" do
      state = GcpKmsCase.state()

      assert GcpKms.crypto_key_name(state, @selector) ==
               "projects/myapp-test/locations/us-east1/keyRings/scope-keys/cryptoKeys/" <>
                 "s-22vace25ff5utle65n6vhw3e5iyuntnsgrpkmmuurm4ysbotro2q"
    end

    # mutation: encode base64 instead - `=` and `+` are outside GCP's
    # [a-zA-Z0-9_-] id charset and the case folding differs.
    test "is inside GCP's id charset and length limit" do
      state = GcpKmsCase.state()
      id = state |> GcpKms.crypto_key_name(@selector) |> String.split("/") |> List.last()

      assert String.match?(id, ~r/\A[a-z2-7-]{1,63}\z/)
      assert String.length(id) == 54
    end

    test "is stable for one selector and distinct across selectors" do
      state = GcpKmsCase.state()

      assert GcpKms.crypto_key_name(state, @selector) ==
               GcpKms.crypto_key_name(state, @selector)

      refute GcpKms.crypto_key_name(state, @selector) ==
               GcpKms.crypto_key_name(state, @unknown)
    end

    # mutation: ignore :key_id_fun - the documented escape hatch silently
    # stops being one.
    test "is the host's when key_id_fun is configured" do
      state = GcpKmsCase.state(key_id_fun: fn selector -> "host-" <> selector end)

      assert String.ends_with?(GcpKms.crypto_key_name(state, @selector), "/host-scope-42")
    end
  end

  describe "the additional authenticated data (ADR-0007 decision 5)" do
    # mutation: change a length width, drop the keys from the pre-image, or
    # sort differently - each one is a format change that makes every stored
    # wrapping permanently undecryptable, against a key GCP will not delete.
    test "encodes the record's worked vector to the byte" do
      aad = Aad.encode(Envelope.binding("abc", 1, "encryptor-scope"))

      assert byte_size(aad) == 137

      assert binary_part(aad, 0, 44) ==
               <<0, 23>> <>
                 "encryptor-key-namespace" <> <<0, 0, 0, 15>> <> "encryptor-scope"
    end

    # ADR-0009 Amendment A's second wire: A1 rows 3, 4 and 5 are what Cloud
    # KMS authenticates, so the whole v2 AAD is written out here, pair by
    # pair in bytewise key order. sabotage: respelled `Encryptor.Envelope`'s
    # @scope_ref_key to "encryptor-tenant-ref" - red; respelled @wrap_purpose
    # to "tenant-key-wrap" - red.
    test "is, for the v2 binding, the recorded bytes" do
      assert Aad.encode(Envelope.binding("abc", 1, "encryptor-scope")) ==
               <<0, 23>> <>
                 "encryptor-key-namespace" <>
                 <<0, 0, 0, 15>> <>
                 "encryptor-scope" <>
                 <<0, 21>> <>
                 "encryptor-key-version" <>
                 <<0, 0, 0, 1>> <>
                 "1" <>
                 <<0, 17>> <>
                 "encryptor-purpose" <>
                 <<0, 0, 0, 14>> <>
                 "scope-key-wrap" <>
                 <<0, 19>> <> "encryptor-scope-ref" <> <<0, 0, 0, 3>> <> "abc"
    end

    test "sorts bytewise by key and length-delimits both halves of every pair" do
      aad = Aad.encode(%{"b" => "22", "a" => "1"})

      assert aad ==
               <<0, 1>> <>
                 "a" <> <<0, 0, 0, 1>> <> "1" <> <<0, 1>> <> "b" <> <<0, 0, 0, 2>> <> "22"
    end
  end

  describe "provision/2 (ADR-0007 decisions 3 and 6)" do
    # mutation: return the selector instead of the scope_ref - the raw scope
    # identifier lands in the wrapped-key store, reversing the property
    # ADR-0004 decision 4's amendment established.
    test "returns a row keyed by scope_ref, with neither the selector nor the plaintext" do
      {state, row} = GcpKmsCase.provisioned(@selector)

      assert row.scope_ref == Reference.derive(GcpKmsCase.subkey(), @selector)
      assert row.version == 1
      assert row.namespace == "encryptor-scope"
      assert row.name == "s/" <> row.scope_ref <> "/v1"
      assert row.bits == 256
      assert is_binary(row.wrapped)
      assert row.key_id == key_id(state, @selector)

      refute Enum.any?(Map.values(row), &(&1 == @selector))
      refute Map.has_key?(row, :material)
      refute Map.has_key?(row, :key)
    end

    # mutation: send a rotation schedule, or a purpose other than
    # ENCRYPT_DECRYPT - decision 3 and decision 7 both forbid it.
    test "creates the key with ENCRYPT_DECRYPT, the configured protection level and no rotation" do
      state = GcpKmsCase.state(http_client: EchoKms, protection_level: :hsm)

      assert {:ok, _row} = GcpKms.provision(state, @selector)

      assert_received {:kms_request, url, body, opts}
      assert url =~ "/keyRings/scope-keys/cryptoKeys?cryptoKeyId=s-"
      assert body["purpose"] == "ENCRYPT_DECRYPT"
      assert body["versionTemplate"] == %{"protectionLevel" => "HSM"}
      refute Map.has_key?(body, "rotationPeriod")
      assert opts[:timeout] == 5_000
    end

    # mutation: treat ALREADY_EXISTS as a failure - a provision that
    # half-succeeded can then never be retried, and the key cannot be deleted.
    test "treats an already-created key as success for the create step" do
      state = GcpKmsCase.state(http_client: ExistingKeyKms)

      assert {:ok, row} = GcpKms.provision(state, @selector)
      assert row.version == 1
    end

    test "reports a refused create as key_unavailable" do
      state = GcpKmsCase.state(http_client: ForbiddenKms)

      assert {:error, {:key_unavailable, @selector}} = GcpKms.provision(state, @selector)
    end

    test "reports a failed wrap as key_unavailable" do
      state = GcpKmsCase.state(http_client: EncryptFailsKms)

      assert {:error, {:key_unavailable, @selector}} = GcpKms.provision(state, @selector)
    end

    # mutation: accept :default - a scope reference has no meaning for it and
    # the derivation would raise.
    test "refuses a selector that is not a non-empty string" do
      state = GcpKmsCase.state()

      assert {:error, {:unknown_key, :default}} = GcpKms.provision(state, :default)
      assert {:error, {:unknown_key, ""}} = GcpKms.provision(state, "")
    end

    # sabotage: made unused/3 answer :ok for every store answer - red,
    # because a second provision for a stored scope then mints new bytes
    # under the version-1 name the stored row already carries.
    test "refuses a scope the store already holds a row for, before any GCP call" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = GcpKmsCase.state(store: store([row]), http_client: EchoKms)

      assert {:error, {:key_name_in_use, @selector}} = GcpKms.provision(state, @selector)
      refute_received {:kms_request, _url, _body, _opts}
    end

    # sabotage: made unused/3 answer :ok when the store failed - red, because
    # a store that could not say whether the name is in use is then read as
    # one that said it is not.
    test "reads an unknown_key or empty store as unused, and a failed one as unavailable" do
      unknown = GcpKmsCase.state(store: fn _ref -> {:error, {:unknown_key, "x"}} end)
      failing = GcpKmsCase.state(store: fn _ref -> {:error, :timeout} end)

      assert {:ok, %{version: 1}} = GcpKms.provision(unknown, @selector)
      assert {:error, {:key_unavailable, @selector}} = GcpKms.provision(failing, @selector)
    end

    # sabotage: removed unused/3's invalid_key_descriptor clause - red, because
    # provision then answers key_unavailable for the store term the read path
    # passes through.
    test "passes a store's invalid key descriptor through, as the read path does" do
      refusal = {:invalid_key_descriptor, :invalid_row}
      refusing = GcpKmsCase.state(store: fn _ref -> {:error, refusal} end, http_client: EchoKms)

      assert {:error, ^refusal} = GcpKms.provision(refusing, @selector)
      assert {:error, ^refusal} = GcpKms.encryption_key(refusing, @selector)
      refute_received {:kms_request, _url, _body, _opts}
    end

    # mutation: derive the master key from anything - decision 1 keeps
    # ADR-0003 decision 1's independent 32 CSPRNG bytes per scope.
    test "mints independent material on every call" do
      {state, first} = GcpKmsCase.provisioned(@selector)
      {:ok, second} = GcpKms.provision(state, @selector)

      refute first.wrapped == second.wrapped
    end
  end

  describe "resolution" do
    # mutation: resolve from the selector rather than the derived scope_ref -
    # the store is keyed by reference, never by a raw scope identifier.
    test "unwraps the stored row into an AES descriptor the vault can build" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = GcpKmsCase.state(store: store([row]))

      assert {:ok, %Aes{} = descriptor} = GcpKms.encryption_key(state, @selector)
      assert descriptor.namespace == row.namespace
      assert descriptor.name == row.name
      assert descriptor.bits == 256
      assert byte_size(descriptor.material) == 32
    end

    # mutation: rebuild the AAD from anything but the row's own fields - a
    # wrapping moved between scopes or versions then unwraps silently, which
    # is the property the binding exists to buy.
    test "fails closed on a row whose claimed version does not match its blob" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = GcpKmsCase.state(store: store([%{row | version: 2}]))

      assert {:error, {:invalid_key_descriptor, {:kms_refused, 400}}} =
               GcpKms.encryption_key(state, @selector)
    end

    test "fails closed on a wrapping moved to another scope's row" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      {_other_state, other} = GcpKmsCase.provisioned(@unknown)
      state = GcpKmsCase.state(store: store([%{row | wrapped: other.wrapped}]))

      assert {:error, {:invalid_key_descriptor, {:kms_refused, 400}}} =
               GcpKms.encryption_key(state, @selector)
    end

    # mutation: answer {:key_unavailable, _} for a selector with no rows - an
    # operator then retries forever against a settled negative answer, and
    # ADR-0003 decision 8 forbids resolving into a create.
    test "answers a selector with no rows with a settled unknown_key" do
      state = GcpKmsCase.state()

      assert {:error, {:unknown_key, @selector}} = GcpKms.encryption_key(state, @selector)
      assert {:error, {:unknown_key, @selector}} = GcpKms.decryption_keys(state, @selector)
      assert {:error, {:unknown_key, :default}} = GcpKms.encryption_key(state, :default)
      assert {:error, {:unknown_key, :default}} = GcpKms.decryption_keys(state, :default)
    end

    # mutation: return the store's own term unchanged - a host's store failure
    # would leak a term outside this package's closed vocabulary.
    test "maps a store failure onto the closed vocabulary" do
      timing_out = GcpKmsCase.state(store: fn _ref -> {:error, :timeout} end)
      settled = GcpKmsCase.state(store: fn _ref -> {:error, {:unknown_key, @selector}} end)
      off_contract = GcpKmsCase.state(store: fn _ref -> [%{}] end)

      assert {:error, {:key_unavailable, @selector}} =
               GcpKms.encryption_key(timing_out, @selector)

      assert {:error, {:unknown_key, @selector}} = GcpKms.encryption_key(settled, @selector)

      assert {:error, {:invalid_key_descriptor, {:store_off_contract, :unnameable}}} =
               GcpKms.encryption_key(off_contract, @selector)
    end

    # mutation: skip validate_row/1 - a hand-edited row reaches the AAD and
    # the descriptor, and the failure surfaces as a decrypt of application
    # data rather than as a refused row.
    test "refuses a row that cannot rebuild a binding and a descriptor" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      broken = GcpKmsCase.state(store: store([Map.delete(row, :key_id)]))
      not_a_row = GcpKmsCase.state(store: fn _ref -> {:ok, [:nonsense]} end)

      assert {:error, {:invalid_key_descriptor, :invalid_row}} =
               GcpKms.encryption_key(broken, @selector)

      assert {:error, {:invalid_key_descriptor, {:not_a_row, :nonsense}}} =
               GcpKms.encryption_key(not_a_row, @selector)
    end

    # sabotage: dropped the scope_ref match from validate_row/2's head - red,
    # because another scope's whole row then unwraps under its own binding
    # and this scope is handed another scope's master key.
    test "refuses another scope's row on both paths, before any Decrypt" do
      {_state, other} = GcpKmsCase.provisioned(@unknown)
      state = GcpKmsCase.state(store: store([other]), http_client: EchoKms)

      assert {:error, {:invalid_key_descriptor, :invalid_row}} =
               GcpKms.encryption_key(state, @selector)

      assert {:error, {:invalid_key_descriptor, :invalid_row}} =
               GcpKms.decryption_keys(state, @selector)

      refute_received {:kms_request, _url, _body, _opts}
    end

    # sabotage: checked the scope_ref of the newest row only - red, because
    # an older row naming another scope then joins this scope's decryption
    # candidates.
    test "refuses the whole candidate list when an older row names another scope" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      {_other_state, other} = GcpKmsCase.provisioned(@unknown)
      state = GcpKmsCase.state(store: store([row, other]), http_client: EchoKms)

      assert {:error, {:invalid_key_descriptor, :invalid_row}} =
               GcpKms.decryption_keys(state, @selector)

      assert {:error, {:invalid_key_descriptor, :invalid_row}} =
               GcpKms.encryption_key(state, @selector)

      refute_received {:kms_request, _url, _body, _opts}
    end

    # mutation: widen the row's `bits` check back to the three AES widths -
    # the provider then accepts a row it could never have written itself and
    # hands on a width `Encryptor.Provider.provisioned/0` does not admit
    # (ADR-0007 decision 6 fixes it at 256).
    test "refuses a row whose declared bits are not the provisioned width" do
      {_state, row} = GcpKmsCase.provisioned(@selector)

      for bits <- [128, 192] do
        state = GcpKmsCase.state(store: store([Map.put(row, :bits, bits)]))

        assert {:error, {:invalid_key_descriptor, :invalid_row}} =
                 GcpKms.encryption_key(state, @selector)
      end
    end

    # mutation: trust the size the row claims - a descriptor whose material is
    # shorter than its declared bits is a keyring the engine cannot build.
    test "refuses material whose size does not match the row's declared bits" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = GcpKmsCase.state(store: store([row]), http_client: ShortKeyKms)

      assert {:error, {:invalid_key_descriptor, :material_size}} =
               GcpKms.encryption_key(state, @selector)
    end

    test "reports an unreachable service as key_unavailable" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = GcpKmsCase.state(store: store([row]), http_client: UnreachableKms)

      assert {:error, {:key_unavailable, @selector}} = GcpKms.encryption_key(state, @selector)
      assert {:error, {:key_unavailable, @selector}} = GcpKms.decryption_keys(state, @selector)
    end

    test "reports a token the server will not mint as key_unavailable" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = GcpKmsCase.state(store: store([row]), goth: {FailingToken, :test_goth})

      assert {:error, {:key_unavailable, @selector}} = GcpKms.encryption_key(state, @selector)
      assert {:error, {:key_unavailable, @selector}} = GcpKms.decryption_keys(state, @selector)
    end

    # mutation: answer {:key_unavailable, _} for every Decrypt status again -
    # a caller then retries an AAD mismatch or a missing version forever
    # (ADR-0007 Amendment B).
    test "reports a Decrypt 400 or 404 as a permanent kms_refused on both paths" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = GcpKmsCase.state(store: store([row]), http_client: DecryptStatusKms)

      for status <- [400, 404] do
        Process.put(DecryptStatusKms, status)
        reason = {:invalid_key_descriptor, {:kms_refused, status}}

        assert {:error, ^reason} = GcpKms.decryption_keys(state, @selector)
        assert {:error, ^reason} = GcpKms.encryption_key(state, @selector)
      end
    end

    # mutation: add 403 to the refused statuses - a provider-level suspension
    # (an IAM binding revoked) then answers the permanent family instead of
    # the key_unavailable ADR-0005 Amendment A's A3 and A4 promise.
    test "keeps key_unavailable for an IAM denial, a throttle and a server error" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = GcpKmsCase.state(store: store([row]), http_client: DecryptStatusKms)

      for status <- [403, 429, 500, 503] do
        Process.put(DecryptStatusKms, status)

        assert {:error, {:key_unavailable, @selector}} = GcpKms.decryption_keys(state, @selector)
        assert {:error, {:key_unavailable, @selector}} = GcpKms.encryption_key(state, @selector)
      end
    end

    # The disclosed set: the Decrypt statuses a public reason can name.
    # mutation: add 403 to, or remove 404 from, the refused statuses - the
    # literal list below no longer matches.
    test "names exactly the statuses 400 and 404 in a kms_refused reason" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = GcpKmsCase.state(store: store([row]), http_client: DecryptStatusKms)

      statuses = [300, 400, 401, 403, 404, 408, 409, 412, 429, 500, 502, 503, 504]

      refused =
        Enum.filter(statuses, fn status ->
          Process.put(DecryptStatusKms, status)

          match?(
            {:error, {:invalid_key_descriptor, {:kms_refused, ^status}}},
            GcpKms.decryption_keys(state, @selector)
          )
        end)

      assert refused == [400, 404]
    end

    # mutation: return the candidates oldest first - writes then go under a
    # key that is not the newest the provider admits to.
    test "answers every live version newest first, with the newest as the encryption key" do
      {provisioning, first} = GcpKmsCase.provisioned(@selector)
      second = next_version(provisioning, first)
      state = GcpKmsCase.state(store: store([second, first]))

      assert {:ok, [newest, previous]} = GcpKms.decryption_keys(state, @selector)
      assert {:ok, ^newest} = GcpKms.encryption_key(state, @selector)
      assert newest.name == second.name
      assert previous.name == first.name
      refute newest.material == previous.material
    end

    test "refuses the whole candidate list when one row will not unwrap" do
      {provisioning, first} = GcpKmsCase.provisioned(@selector)
      second = next_version(provisioning, first)
      state = GcpKmsCase.state(store: store([%{second | version: 7}, first]))

      assert {:error, {:invalid_key_descriptor, {:kms_refused, 400}}} =
               GcpKms.decryption_keys(state, @selector)
    end
  end

  describe "the unwrap cache (ADR-0012)" do
    # Time is an argument: the provider reads the clock below in the calling
    # process, and a test moves it with at/1. Nothing sleeps.
    setup do
      cache = :"enc_gcp_kms_cache_#{System.unique_integer([:positive])}"
      clock = fn -> Process.get(:enc_b8vs_now, 0) end

      start_supervised!(
        {UnwrapCache, name: cache, max_age: 60, max_entries: 16, sweep_interval: :infinity}
      )

      capture(cache)

      %{cache: cache, option: [name: cache, clock: clock]}
    end

    # sabotage: init/1 stored unwrap_cache: %{} when absent - red; with the
    # option absent the state must carry nil, so unwrap/3 takes 0.9.0's path.
    test "init/1 without the option keeps today's state" do
      assert {:ok, %{unwrap_cache: nil}} = GcpKms.init(GcpKmsCase.opts())
    end

    # sabotage: init/1 ignored the given clock - red, the clock answers a
    # monotonic time, not 0.
    test "init/1 accepts a name and a clock", %{cache: cache, option: option} do
      assert {:ok, %{unwrap_cache: %{name: ^cache, clock: clock}}} =
               GcpKms.init(GcpKmsCase.opts(unwrap_cache: option))

      assert clock.() == 0
    end

    # sabotage: the default clock answered an atom - red.
    test "init/1 defaults the clock to monotonic milliseconds", %{cache: cache} do
      assert {:ok, state} = GcpKms.init(GcpKmsCase.opts(unwrap_cache: [name: cache]))
      assert is_integer(state.unwrap_cache.clock.())
    end

    # sabotage: accepted any term as the name - red.
    test "init/1 refuses a name that is not an atom" do
      assert {:error, {:invalid_config, :provider, :unwrap_cache}} =
               GcpKms.init(GcpKmsCase.opts(unwrap_cache: [name: "cache"]))

      assert {:error, {:invalid_config, :provider, :unwrap_cache}} =
               GcpKms.init(GcpKmsCase.opts(unwrap_cache: [clock: fn -> 0 end]))
    end

    # sabotage: accepted any term as the clock - red.
    test "init/1 refuses a clock that is not a zero-arity function", %{cache: cache} do
      assert {:error, {:invalid_config, :provider, {:not_a_closure, :unwrap_cache_clock}}} =
               GcpKms.init(GcpKmsCase.opts(unwrap_cache: [name: cache, clock: :now]))
    end

    # sabotage: dropped the unknown-key check from unwrap_cache_option/1 -
    # red; a bound given here would read as set and be ignored.
    test "init/1 refuses an unknown key inside the option", %{cache: cache} do
      assert {:error, {:invalid_config, :provider, :unwrap_cache}} =
               GcpKms.init(GcpKmsCase.opts(unwrap_cache: [name: cache, max_age: 60]))

      assert {:error, {:invalid_config, :provider, :unwrap_cache}} =
               GcpKms.init(GcpKmsCase.opts(unwrap_cache: :yes))
    end

    # The bypass (ADR-0012 decision 7) is the runtime answer to a cache that
    # is not running, so init/1 does not look for the process.
    # sabotage: init/1 required a process under the name - red.
    test "init/1 does not require the process to be running" do
      assert {:ok, %{unwrap_cache: %{name: :enc_no_such_cache}}} =
               GcpKms.init(GcpKmsCase.opts(unwrap_cache: [name: :enc_no_such_cache]))
    end

    # sabotage: the owner answered :miss for a fresh entry - red, 2 Decrypt
    # calls.
    test "a second call inside max_age makes no Decrypt", %{cache: cache, option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, store([row]))

      at(0)
      assert {:ok, [%Aes{material: m1}]} = GcpKms.decryption_keys(state, @selector)
      at(59_999)
      assert {:ok, [%Aes{material: ^m1}]} = GcpKms.decryption_keys(state, @selector)

      assert decrypts() == 1
      assert events(cache) == [:missed, :hit]
    end

    # sabotage: fetch/3 ignored the age - red, 1 Decrypt.
    test "a call at max_age unwraps again", %{option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, store([row]))

      at(0)
      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)
      at(60_000)
      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)

      assert decrypts() == 2
    end

    # sabotage: consulted a default cache when the option was absent - red.
    test "without the option, one Decrypt per call and no cache event" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = GcpKmsCase.state(store: store([row]), http_client: CountingKms)

      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)
      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)

      assert decrypts() == 2
      assert own_events() == []
    end

    # sabotage: keyed the cache on the CryptoKey resource name alone - red,
    # the second version is served the first's material. Dropping the version
    # alone leaves this green: the two rows' wrapped bytes differ, so the
    # digest still parts them.
    test "two versions are two entries", %{option: option} do
      {provisioning, first} = GcpKmsCase.provisioned(@selector)
      second = next_version(provisioning, first)
      state = cached(option, store([second, first]))

      assert {:ok, [newest, previous]} = GcpKms.decryption_keys(state, @selector)
      assert decrypts() == 2
      assert {:ok, [^newest, ^previous]} = GcpKms.decryption_keys(state, @selector)
      assert decrypts() == 0
      refute newest.material == previous.material
    end

    # sabotage: dropped the wrapped digest from cache_key/2 - red, the old
    # material is served for the re-wrapped row.
    test "a re-wrapped row at the same version does not reuse the old entry", %{option: option} do
      {provisioning, row} = GcpKmsCase.provisioned(@selector)
      rewrapped = rewrap(provisioning, row)
      Process.put(:enc_b8vs_rows, [row])
      state = cached(option, fn _ref -> {:ok, Process.get(:enc_b8vs_rows)} end)

      {:ok, [first]} = GcpKms.decryption_keys(state, @selector)
      assert decrypts() == 1

      Process.put(:enc_b8vs_rows, [rewrapped])
      {:ok, [second]} = GcpKms.decryption_keys(state, @selector)

      assert decrypts() == 1
      refute second.material == first.material
    end

    # sabotage: fetch/3 ignored the age - red, the expired key is served while
    # Cloud KMS is down.
    test "an expired entry and Cloud KMS down answer no stale key", %{option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, store([row]))

      at(0)
      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)
      Process.put(CountingKms, [503])
      at(60_000)

      assert {:error, {:key_unavailable, @selector}} = GcpKms.decryption_keys(state, @selector)

      at(60_001)
      assert {:ok, _keys} = GcpKms.decryption_keys(state, @selector)
      assert decrypts() == 3
    end

    # sabotage: stored junk under the key on a failed Decrypt - red, the next
    # call makes no Decrypt.
    test "a refused Decrypt is not cached", %{cache: cache, option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, store([row]))
      Process.put(CountingKms, [404, 404])
      reason = {:invalid_key_descriptor, {:kms_refused, 404}}

      assert {:error, ^reason} = GcpKms.decryption_keys(state, @selector)
      assert {:error, ^reason} = GcpKms.decryption_keys(state, @selector)
      assert decrypts() == 2
      assert UnwrapCache.size(cache) == 0
    end

    # sabotage: stored junk under the key on a failed Decrypt - red, the next call
    # makes no Decrypt.
    test "a transient failure is not cached", %{option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, store([row]))
      Process.put(CountingKms, [429])

      assert {:error, {:key_unavailable, @selector}} = GcpKms.decryption_keys(state, @selector)
      assert {:ok, _keys} = GcpKms.decryption_keys(state, @selector)
      assert decrypts() == 2
    end

    # sabotage: stored junk under the key on a failed Decrypt - red, the cache
    # holds an entry.
    test "a wrong-size answer is not cached", %{cache: cache, option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)

      state =
        GcpKmsCase.state(store: store([row]), http_client: ShortKeyKms, unwrap_cache: option)

      assert {:error, {:invalid_key_descriptor, :material_size}} =
               GcpKms.decryption_keys(state, @selector)

      assert UnwrapCache.size(cache) == 0
    end

    # sabotage: dropped rows/2's clause for an empty store answer - red, the
    # empty answer no longer settles as unknown_key.
    test "no row is unknown_key before any cache step, warm or not", %{option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      Process.put(:enc_b8vs_rows, [row])
      state = cached(option, fn _ref -> {:ok, Process.get(:enc_b8vs_rows)} end)

      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)
      _drained = {decrypts(), own_events()}
      Process.put(:enc_b8vs_rows, [])

      assert {:error, {:unknown_key, @selector}} = GcpKms.decryption_keys(state, @selector)
      assert decrypts() == 0
      assert own_events() == []
    end

    # sabotage: the owner answered :miss for a fresh entry - red, two Decrypts.
    test "authorized: a scope reads its own cached key", %{option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, store([row]))

      {:ok, [%Aes{material: m1}]} = GcpKms.decryption_keys(state, @selector)
      _drained = decrypts()

      assert {:ok, [%Aes{material: ^m1}]} = GcpKms.decryption_keys(state, @selector)
      assert decrypts() == 0
    end

    # sabotage: looked the row up in the cache before validate_rows/2 - red,
    # another scope's warm key is served.
    test "unauthorized: another scope's row is refused before the cache", %{option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, fn _ref -> {:ok, [row]} end)

      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)
      _drained = {decrypts(), own_events()}

      assert {:error, {:invalid_key_descriptor, :invalid_row}} =
               GcpKms.decryption_keys(state, @other)

      assert decrypts() == 0
      assert own_events() == []
    end

    # sabotage: keyed the cache on the version and namespace alone - red,
    # scope-43 is served scope-42's material. Dropping scope_ref alone leaves
    # this green: scope-43 has its own resource name and wrapped bytes; the
    # moved-wrapping test below is the one that isolates scope_ref.
    test "other scope: a warm scope never satisfies a second scope", %{option: option} do
      {provisioning, row} = GcpKmsCase.provisioned(@selector)
      {_other_state, other} = GcpKmsCase.provisioned(@other)
      state = cached(option, two_scopes(row, other))

      {:ok, [%Aes{material: m1}]} = GcpKms.decryption_keys(state, @selector)
      _drained = decrypts()

      assert {:ok, [%Aes{material: m2}]} = GcpKms.decryption_keys(state, @other)
      assert_received {:kms_decrypt, key_id}
      assert key_id == key_id(provisioning, @other)
      refute m2 == m1
    end

    # Two scopes sharing one CryptoKey through a host's key_id_fun, and a
    # store that answers scope-43 a row carrying scope-43's own reference but
    # scope-42's wrapping: validate_row/2 passes it, and only the binding in
    # Decrypt refuses it. A warm scope-42 entry must not answer first.
    # sabotage: dropped scope_ref from cache_key/2 - red, scope-43 is served
    # scope-42's key.
    test "a wrapping moved to another scope's row is refused with the cache warm", %{
      option: option
    } do
      shared = [key_id_fun: fn _selector -> "s-shared" end]
      {_state, row} = GcpKmsCase.provisioned(@selector, shared)
      ref_43 = Reference.derive(GcpKmsCase.subkey(), @other)
      moved = %{row | scope_ref: ref_43, name: Envelope.key_name(ref_43, row.version)}

      state =
        GcpKmsCase.state(
          [store: two_scopes(row, moved), http_client: CountingKms, unwrap_cache: option] ++
            shared
        )

      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)

      assert {:error, {:invalid_key_descriptor, {:kms_refused, 400}}} =
               GcpKms.decryption_keys(state, @other)

      assert decrypts() == 2
    end

    # sabotage: built the cache key from the bare key id rather than the
    # resource name - red, a configuration on another ring is served the
    # first ring's entry.
    test "a second key ring sharing the cache never shares an entry", %{option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, store([row]))

      other_ring =
        GcpKmsCase.state(
          store: store([row]),
          http_client: CountingKms,
          unwrap_cache: option,
          key_ring: "other-ring"
        )

      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)
      {:ok, _keys} = GcpKms.decryption_keys(other_ring, @selector)

      assert decrypts() == 2
    end

    # A host clock is checked only for its arity at init/1, so what it
    # answers is checked on every call. fetch/3 refuses a time that is not an
    # integer with a function clause error, and that error's blamed arguments
    # would print the cache key.
    # sabotage: passed the clock's answer to fetch/3 unchecked - red, the read
    # raises.
    test "a clock that answers no integer is bypassed, and nothing raises", %{cache: cache} do
      {_state, row} = GcpKmsCase.provisioned(@selector)

      for answer <- [1.5, nil, ~U[2026-12-10 00:00:00Z]] do
        state = cached([name: cache, clock: fn -> answer end], store([row]))
        resolve = fn -> GcpKms.decryption_keys(state, @selector) end

        assert {:ok, [%Aes{}]} = no_raise(resolve)
      end

      assert decrypts() == 3
      assert UnwrapCache.size(cache) == 0
      assert own_events() == [:bypassed, :bypassed, :bypassed]
    end

    # sabotage: let fetch/3 pass a dead owner's exit through - red, the read exits.
    test "a cache process that is not running is bypassed" do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached([name: :enc_no_such_cache], store([row]))
      resolve = fn -> GcpKms.decryption_keys(state, @selector) end

      assert {:ok, _keys} = no_exit(resolve)
      assert {:ok, _keys} = no_exit(resolve)
      assert decrypts() == 2
      assert own_events() == [:bypassed, :bypassed]
    end

    # sabotage: made delete_target/2's select delete nothing - red, one Decrypt.
    test "after a clear the next call unwraps again", %{cache: cache, option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, store([row]))

      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)
      _answer = UnwrapCache.clear(cache, row.scope_ref)
      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)

      assert decrypts() == 2
    end

    # sabotage: put the whole reason in :reason_tag - red, the reason_tag is
    # not the head and the status rides along.
    test "the :missed event carries the latency and the outcome", %{option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, store([row]))

      at(0)
      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)
      Process.put(CountingKms, [503])
      at(60_000)
      {:error, _reason} = GcpKms.decryption_keys(state, @selector)

      assert [{ok_m, ok_md}, {error_m, error_md}] = missed()
      assert is_integer(ok_m.duration) and ok_m.duration >= 0
      assert is_integer(error_m.duration) and error_m.duration >= 0
      assert ok_md == %{cache: option[:name], outcome: :ok}

      assert error_md == %{cache: option[:name], outcome: :error, reason_tag: :key_unavailable}
    end

    # sabotage: dropped the wrapped digest from cache_key/2 - red, the moved
    # wrapping is served the honest row's warm entry.
    test "the binding checks still fail closed with the cache warm", %{
      cache: cache,
      option: option
    } do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      {_other_state, other} = GcpKmsCase.provisioned(@other)
      Process.put(:enc_b8vs_rows, [row])
      state = cached(option, fn _ref -> {:ok, Process.get(:enc_b8vs_rows)} end)

      {:ok, _keys} = GcpKms.encryption_key(state, @selector)

      Process.put(:enc_b8vs_rows, [%{row | version: 2}])

      assert {:error, {:invalid_key_descriptor, {:kms_refused, 400}}} =
               GcpKms.encryption_key(state, @selector)

      Process.put(:enc_b8vs_rows, [%{row | wrapped: other.wrapped}])

      assert {:error, {:invalid_key_descriptor, {:kms_refused, 400}}} =
               GcpKms.encryption_key(state, @selector)

      assert UnwrapCache.size(cache) == 1
    end

    # sabotage: the owner answered :miss for a fresh entry - red, two Decrypts.
    test "encryption_key/2 shares the cache with the read side", %{option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, store([row]))

      {:ok, [%Aes{material: m1}]} = GcpKms.decryption_keys(state, @selector)
      _drained = decrypts()

      assert {:ok, %Aes{material: ^m1}} = GcpKms.encryption_key(state, @selector)
      assert decrypts() == 0
    end

    # sabotage: unwrapped every row on the write side - red, 2 Decrypt calls.
    test "encryption_key/2 unwraps only the newest row", %{cache: cache, option: option} do
      {provisioning, first} = GcpKmsCase.provisioned(@selector)
      second = next_version(provisioning, first)
      state = cached(option, store([second, first]))

      {:ok, _key} = GcpKms.encryption_key(state, @selector)

      assert decrypts() == 1
      assert UnwrapCache.size(cache) == 1
    end

    # The vault's suspension gate runs ahead of both provider callbacks
    # (ADR-0010 decision 3), and so ahead of the cache.
    # sabotage: let the vault's suspension gate allow every scope - red, the read
    # reaches the cache.
    test "a vault-suspended scope never reaches the cache", %{option: option} do
      {_state, row} = GcpKmsCase.provisioned(@selector)
      opts = [store: store([row]), http_client: CountingKms, unwrap_cache: option]

      start_supervised!(
        Supervisor.child_spec({GcpKmsVaults.Cached, provider: {GcpKms, opts}},
          restart: :temporary
        )
      )

      {:ok, ciphertext} = GcpKmsVaults.Cached.encrypt("4111", key: @selector)
      :ok = Encryptor.Vault.suspend(GcpKmsVaults.Cached, @selector)
      _drained = own_events()

      assert {:error, %Encryptor.Error{reason: {:key_unavailable, @selector}}} =
               GcpKmsVaults.Cached.decrypt(ciphertext, key: @selector)

      assert own_events() == []
    end

    # Every event of a whole read, inspected without limits, names no key,
    # no wrapped blob, no selector, no scope reference, no key id and no
    # resource name: the cache's name and atoms are all it carries.
    # sabotage: added the unwrapped descriptor to the :missed metadata - red.
    test "no event of a whole read carries a key-shaped value", %{cache: cache, option: option} do
      {provisioning, row} = GcpKmsCase.provisioned(@selector)
      state = cached(option, store([row]))

      at(0)
      {:ok, [%Aes{material: material}]} = GcpKms.decryption_keys(state, @selector)
      at(10)
      {:ok, _keys} = GcpKms.decryption_keys(state, @selector)
      {:ok, 1} = UnwrapCache.clear(cache, row.scope_ref)
      Process.put(CountingKms, [503])
      at(20)
      {:error, _reason} = GcpKms.decryption_keys(state, @selector)

      rendered = inspect(drain_events(), limit: :infinity, printable_limit: :infinity)

      secrets = [
        material,
        row.wrapped,
        @selector,
        row.scope_ref,
        row.key_id,
        GcpKms.crypto_key_name(provisioning, @selector)
      ]

      for secret <- secrets, form <- [secret, inspect(secret), Base.encode64(secret)] do
        refute String.contains?(rendered, form)
      end
    end
  end

  defp cached(option, store_fun) do
    GcpKmsCase.state(store: store_fun, http_client: CountingKms, unwrap_cache: option)
  end

  defp at(now), do: Process.put(:enc_b8vs_now, now)

  # An exit is the failure the bypass test guards against, so it is turned
  # into a value its assertion can compare.
  # A raise is the failure the clock test guards against, so it is turned
  # into a value its assertion can compare; the exception is not kept, since
  # its message is the thing that must never print.
  defp no_raise(fun) do
    fun.()
  rescue
    exception -> {:raised, exception.__struct__}
  end

  defp no_exit(fun) do
    fun.()
  catch
    :exit, reason -> {:exited, reason}
  end

  # Counts the Decrypt calls the counting transport reported since the last
  # count, and forgets them.
  defp decrypts(count \\ 0) do
    receive do
      {:kms_decrypt, _key_id} -> decrypts(count + 1)
    after
      0 -> count
    end
  end

  defp two_scopes(row, other) do
    ref_42 = Reference.derive(GcpKmsCase.subkey(), @selector)
    ref_43 = Reference.derive(GcpKmsCase.subkey(), @other)

    fn
      ^ref_42 -> {:ok, [row]}
      ^ref_43 -> {:ok, [other]}
      _ref -> {:ok, []}
    end
  end

  # A row at the same version, wrapping fresh material: what a store would
  # answer after a level-1 rotation re-wrapped it, with new bytes standing in
  # for "a different answer" so the test can tell the two apart.
  defp rewrap(state, row) do
    aad = Aad.encode(Envelope.binding(row.scope_ref, row.version, row.namespace))
    {:ok, wrapped} = Api.encrypt(state, row.key_id, :crypto.strong_rand_bytes(32), aad)

    %{row | wrapped: wrapped}
  end

  @cache_events [
    [:encryptor, :unwrap_cache, :hit],
    [:encryptor, :unwrap_cache, :missed],
    [:encryptor, :unwrap_cache, :bypassed],
    [:encryptor, :unwrap_cache, :evicted],
    [:encryptor, :unwrap_cache, :cleared]
  ]

  # The handler table is global and this file runs async, so an event is
  # forwarded only when this test's process emitted it (the provider emits
  # on the caller) or it names this test's cache (the owner emits evicted
  # and cleared).
  defp capture(cache) do
    id = "enc-b8vs-gk-#{System.unique_integer([:positive])}"

    for event <- @cache_events do
      :telemetry.attach({id, event}, event, &__MODULE__.forward/4, {self(), cache})
      on_exit(fn -> :telemetry.detach({id, event}) end)
    end
  end

  @doc false
  def forward(event, measurements, metadata, {parent, cache}) do
    if self() == parent or metadata[:cache] == cache,
      do: send(parent, {:unwrap_cache_event, event, measurements, metadata})

    :ok
  end

  defp drain_events(acc \\ []) do
    receive do
      {:unwrap_cache_event, event, measurements, metadata} ->
        drain_events([{event, measurements, metadata} | acc])
    after
      0 -> Enum.reverse(acc)
    end
  end

  defp own_events, do: Enum.map(drain_events(), fn {[_, _, name], _m, _md} -> name end)

  defp events(cache) do
    for {[_, _, name], _m, %{cache: ^cache}} <- drain_events(), do: name
  end

  defp missed do
    for {[_, _, :missed], measurements, metadata} <- drain_events(),
        do: {measurements, metadata}
  end

  defp store(rows) do
    scope_ref = Reference.derive(GcpKmsCase.subkey(), @selector)

    fn ref -> if ref == scope_ref, do: {:ok, rows}, else: {:ok, []} end
  end

  # A second live version for one scope: ADR-0007 decision 7's level-2
  # rotation, which is a procedure over the store rather than a second
  # `provision/2`.
  defp next_version(state, row) do
    version = row.version + 1
    aad = Aad.encode(Envelope.binding(row.scope_ref, version, row.namespace))
    {:ok, wrapped} = Api.encrypt(state, row.key_id, :crypto.strong_rand_bytes(32), aad)

    %{
      row
      | version: version,
        name: Envelope.key_name(row.scope_ref, version),
        wrapped: wrapped
    }
  end

  defp key_id(state, selector) do
    state |> GcpKms.crypto_key_name(selector) |> String.split("/") |> List.last()
  end
end
