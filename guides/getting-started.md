# Getting started

This guide stands up two vaults from nothing: a **single-key vault**, which is
what a host wants when one application encrypts its own columns, and a
**scoped vault**, which is what it wants when each scope's data must be
cryptographically separable from every other scope's. A *scope* is whatever
the host keys by: here, a merchant.

The worked domain is card processing. A payments application stores card
data for its own use (single key), and later serves many merchants, each of
whom must be separable and shreddable (one scope per merchant).

Everything below is code that runs against the package as it exists on `main`.
Where a statement is a decision rather than a mechanism, the record that fixes
it is cited, because a cryptographic claim you cannot trace to a record is a
claim nobody can review.

## Installing

```elixir
def deps do
  [
    {:encryptor, "~> 0.10.0"}
  ]
end
```

Pin the minor and read the changelog before upgrading: `~> 0.10.0` admits the
0.10.x patch releases and nothing above them. Until 1.0.0, public APIs, storage
formats, and derivation constants may change between releases. The reserved
`encryptor 0.1.0` on Hex predates the implementation and holds no code;
depending on it gets you an empty package.

`encryptor` pulls in `aws_encryption_sdk` and nothing else at runtime.
Raw-keyring usage brings in no AWS, HTTP, or XML libraries.

## Part 1: a single-key vault

### The vault module

A vault is a module in your application. It is the only thing your call sites
ever name:

```elixir
defmodule MyApp.Vault do
  use Encryptor.Vault, otp_app: :my_app

  @impl true
  def init(config) do
    key = Base.decode64!(System.fetch_env!("MY_APP_CARD_KEY"))

    {:ok,
     Keyword.put(config, :provider,
       {Encryptor.Provider.Static,
        key: key, namespace: "acme_payments", name: "card/v1"})}
  end
end
```

`use Encryptor.Vault` takes `:otp_app` and the module name and nothing else of
substance. It generates `encrypt/2`, `decrypt/2`, `rekey/2`, their bang
variants, `start_link/1`, `child_spec/1`, `stop/0`, `config/0` and `started?/0`
on your module (ADR-0001 decision 1).

Add it to your supervision tree:

```elixir
children = [
  MyApp.Repo,
  MyApp.Vault,
  MyAppWeb.Endpoint
]
```

### Key material arrives through `init/1`, and only through `init/1`

This is the rule the package enforces most aggressively, so it is worth
stating before anything else.

Configuration is resolved once, when the vault starts, through five layers in
this order (ADR-0001 decision 5):

1. the package defaults,
2. options passed to `use Encryptor.Vault`,
3. `Application.get_env(otp_app, vault)` - your `config/*.exs`,
4. options passed to `start_link/1`,
5. the return of your vault's optional `init/1` callback.

**Layer 5 is where key material belongs, and layers 2 and 3 are where it must
never be.**

Layer 2 is refused mechanically. A `use` option named `:key`, `:keys`,
`:root_key`, `:private_key`, `:passphrase` or `:reference_subkey` - or a
`:provider` option nesting one of those - **fails compilation**, not start:

```elixir
defmodule MyApp.BadVault do
  # ** (ArgumentError) MyApp.BadVault: option :key is key material and may not
  # be passed to `use Encryptor.Vault`.
  use Encryptor.Vault, otp_app: :my_app, key: "hunter2"
end
```

The refusal is a compile error because by the time the vault starts, the secret
is already baked into a `.beam` file and committed to your build artifacts.
`Encryptor.Vault.Config.validate_use_opts!/2` runs while the macro expands.

Layer 3 is not refused mechanically - the package cannot tell a key from any
other binary in your application environment - so it is a discipline: put
everything that is not secret in config, and read the secret in `init/1` from
the environment or your secrets manager. `init/1` is the same pattern
`Ecto.Repo.init/2` uses, and it exists here for the same reason.

### The rest of the configuration

Everything that is not key material goes in application config:

```elixir
# config/config.exs
config :my_app, MyApp.Vault,
  context_profile: :single,
  algorithm_suite_id: 0x0478,
  required_context: ["table", "column"],
  static_encryption_context: %{"app" => "acme_payments"},
  cache: false
```

`:context_profile` and `:provider` are the two settings with no default.
There is no defensible default for where key material comes from, or for
whether a vault is scoped, and a wrong guess at either changes what goes
into a message.

### Why `0x0478`

The default is `0x0578`: AES-256-GCM, HKDF-SHA512, key commitment, **and**
ECDSA P-384 signing. That is the engine's own default, and a wrapper should
not silently weaken what the engine chose - so it is what you get by saying
nothing.

Configure `0x0478` - key commitment kept, the signature dropped - when **the
writer and the reader are the same trust domain** (ADR-0001 decision 9).

Signing exists so a reader can verify a writer it does not trust. When one
application both writes and reads its own encrypted columns, there is no
untrusted writer, and the signature costs an ECDSA P-384 sign on every write,
a verify on every read, and its bytes in every row, in exchange for nothing.
The encrypted-column case is exactly that shape, which is why this guide's
vaults use `0x0478`.

Keep `0x0578` when a ciphertext crosses a trust boundary: written by one
service and read by another that should not be able to forge it, or handed to
a third party. But know exactly what the signature buys there. It stops a
reader from forging a message only where that reader cannot wrap a data key of
its own: a key that is an AWS KMS key (an `Encryptor.Key.Kms` descriptor, as
`Encryptor.Provider.Kms` answers), with the reader's role granted
`kms:Decrypt` on it and neither `kms:GenerateDataKey` nor `kms:Encrypt`. A key
that reaches the vault as AES key material (an `Encryptor.Key.Aes`
descriptor, which is what `Encryptor.Provider.Static` answers, and what
`Encryptor.Provider.GcpKms` answers once it has unwrapped the scope's key)
puts the key that wraps data keys in every reader's hands. Any reader can then
write a message, signed or not, that every other holder of the key accepts,
and the signature says nothing about who wrote it.

Decrypt checks the suite too. A vault refuses a message unless its suite is
the configured one or is in `:accept_suites`: the default refuses any suite
other than the configured one, so a vault configured for `0x0578` refuses a
`0x0478` message under the same key. A host lists old suites in
`:accept_suites` (default empty) during migration: after moving a vault from
one suite to the other, list the old one while `rekey/2` re-encrypts the
messages written under it (the rekey reads under the same setting), then
remove it. So on the KMS path the signature holds while the vault does not
list `0x0478`; a vault that lists it reads unsigned messages again, and a
reader that can unwrap an unsigned message's data key can write another
message under it.

Two suites are accepted and nothing else is. `:commitment_policy` may be
relaxed from `:require_encrypt_require_decrypt` to
`:require_encrypt_allow_decrypt` when you have older non-committed messages to
read, and their suites listed in `:accept_suites` beside it, since a vault
reads only the suite it writes and the suites that list names;
`:forbid_encrypt_allow_decrypt` is refused outright at start, because a
setting that turns key commitment off will eventually be turned off by someone
who does not know what it does (ADR-0001 decision 8).

### The materials cache, and when to turn it on

`:cache` is `false` or a keyword list, and it defaults to `false`. On most
vaults - including all three of this guide's - `false` is the right answer, and
the vault above says so explicitly.

The materials cache sits in front of the **CMM**, not in front of the provider.
A hit saves a data-key generation and the keyring's wrap of it, and saves
nothing your provider does: the provider is asked for a descriptor before there
is a CMM to consult. So the question is not whether your provider is expensive,
it is whether your **keyring** is (ADR-0001 amendment A, A5):

| Provider | Recommended posture |
|---|---|
| `Encryptor.Provider.Static` | `cache: false` - a hit saves a local AES-KW wrap, and the cache measures as a net cost: about +30% per encrypt, +20% per decrypt |
| `Encryptor.Provider.Function`, resolving in memory | `cache: false` - the same shape, the same measurement |
| `Encryptor.Provider.Function`, resolving over I/O | `cache: false` - the round trip is on the resolve path, in front of the cache, so the cache cannot collapse it. A provider that wants its round trips collapsed caches them itself, bounded and documented (ADR-0002 decision 2) |
| `Encryptor.Provider.GcpKms` | `cache: false` - a wrap-provider, so its unwrap is on the resolve path too |
| `Encryptor.Provider.Kms` | `cache: [max_age: ...]` - the keyring-backed case the cache exists for, where a miss is a KMS `GenerateDataKey` or `Decrypt` call |

### `max_age` is required, and has no default

When `:cache` is a list, **`:max_age` is required and the package supplies no
default** (ADR-0001 decision 6):

```elixir
# This vault does not start:
cache: [max_messages: 500]
#=> {:error, %Encryptor.Error{reason: {:missing_config, [:cache, :max_age]}}}
```

`:max_age` is in **seconds**. So is `:recycle_after`. (`:max_messages`
defaults to `10_000`, `:max_bytes` to 1 GiB, `:recycle_after` to
`20 * max_age`.)

The three bounds do not cooperate. `:max_messages` is the one that fires on an
active partition; `:max_age` is the backstop on an idle or slow one; and
`:max_bytes` fires first only above a payload of `max_bytes / max_messages`,
about 107 KB under these defaults (ADR-0001 amendment A, A1 to A3).

There is no default for `max_age` because it is the answer to a question this
package cannot answer for you: **how long a data key may stay in this node's
memory.** Deleting one version's wrapping (the runbook's P4) is not bounded
by it for readability: the provider's shorter candidate list is a new cache
partition, so a running node stops decrypting rows written under that version
at once (ADR-0001 Amendment C), and `max_age` bounds only how long the cached
data keys stay resident. That holds once the provider answers the shorter
list; a provider that keeps its own bounded cache of that answer delays the
retire by that bound. After a rotation mints a new version a write finds a
cold cache partition and wraps under the new one at once, because the write
side's partition carries the resolved key (ADR-0001 Amendment B); only a
vault running a version of this package from before that change keeps a warm
cache wrapping under the old one for up to `max_age`, which is why the
[rotation runbook](rotation-runbook.md) keeps a drain for it.
Deleting every wrapping a scope has (the runbook's P3) is not bounded by it,
for a provider that reads its store on every call: the next call answers
`{:unknown_key, selector}`.

Naming a number forces you to have decided. A shorter `max_age` means more
data-key generations and keyring wraps, and a shorter residency; a longer
one means fewer of both and a longer tail on every rotation.

That whole paragraph assumes deleting the wrapping is what destroys the key,
which is true of every provider in this guide and **not** true of a
keyring-backed one. Under `Encryptor.Provider.Kms` the wrapping key lives in AWS
KMS and never in your store, so the shred is `ScheduleKeyDeletion` on the
scope's KMS key and cache drainage is not what bounds it. ADR-0008 decision 4
reconciles the two shapes row by row; the runbook reproduces its table under
["The shred and the rotate, per key
shape"](rotation-runbook.md#the-shred-and-the-rotate-per-key-shape).

### Encrypting and decrypting

```elixir
{:ok, ciphertext} =
  MyApp.Vault.encrypt(card_number,
    encryption_context: %{"table" => "payment_methods", "column" => "number"}
  )

{:ok, ^card_number} =
  MyApp.Vault.decrypt(ciphertext,
    encryption_context: %{"table" => "payment_methods", "column" => "number"}
  )
```

The return is the complete self-describing AWS Encryption SDK message and
nothing else (ADR-0001 decision 4). You store that one binary. It carries its
own encryption context, its own suite, and the name of the key that wrote it,
so there is no second column to keep in step with it.

The encryption context is covered by the header authentication tag. A pair the
vault does not require, like the static `app` pair, rides **in the clear** in
the header. A required pair, like `table` and `column` here, is bound to the
message without being stored in it, as the AWS Encryption SDK specification
has it: every reader reproduces it, and a wrong value fails the decrypt. Two
things follow, and both matter:

- no pair is secret - a pair in the clear is public to anyone holding the
  ciphertext, and a required one is known to every reader - so putting a value
  in the context is a disclosure decision, and
- no pair can be edited or swapped without breaking the decrypt, which is what
  binds a message to the row and column it was written for.

A decrypt compares the keys present in both the message and the reader's
context, and refuses a key the reader passes that the message's stored context
lacks, so a value written without a `column` key is refused under any `column`
a reader names. A host whose older messages were written before its call sites
passed a key sets the vault's `:legacy_context` to `:accept` while
re-encrypting those pre-context ciphertexts; the default is `:refuse`.
Because `required_context: ["table", "column"]` is configured above, a call
that omits either is refused rather than silently written unbound:

```elixir
MyApp.Vault.encrypt(card_number, encryption_context: %{"table" => "payment_methods"})
#=> {:error, %Encryptor.Error{reason: {:missing_required_context_keys, ["column"]}}}
```

The canonical context keys are `scope_ref`, `table`, `column`, `blob`,
`purpose` and `app` (ADR-0004 decision 2); `scope_ref` carries the scope
reference under its pinned v2 spelling, and part 2 is where it appears. `table` and `column` are yours;
`purpose` and `app` are typically vault configuration; `blob` is the name for a
payload with no table. A signup flow storing a wizard payload, on a vault whose
`:required_context` does not name `table` and `column`, might use:

```elixir
MyApp.PayloadVault.encrypt(wizard_payload,
  encryption_context: %{"blob" => "signup_wizard_variant_b", "purpose" => "pii"}
)
```

You may add your own keys freely. You may not redefine one of the six, and you
may not write under `aws-crypto-` (the engine's) or `encryptor-` (this
package's).

**Nothing that varies per row may go in the context.** Not a primary key, not a
row id, not a timestamp, not a request id. The serialized context is hashed
into the materials cache id, so each distinct context is its own cache entry.
The provider round trip behind it - a key-store read and a root-vault decrypt -
is paid on every call in any case, per row, forever. `table` and `column` are
bounded by your schema; a row id is not. The vault cannot tell the difference
and will not stop you.

## Part 2: a scoped vault

Now the same application serves merchants, and each merchant's data must be
separable: rotatable on its own schedule, and destroyable without touching
anyone else's rows.

The design is a three-level hierarchy (ADR-0003):

| Level | What | Where it lives |
|---|---|---|
| 1, root key | one per deployment | your secrets manager, never encrypts application data |
| 2, scope master key | one per scope per version | 32 random bytes, wrapped by level 1, stored in your key store |
| 3, data key | one per message | generated by the engine, wrapped by level 2, discarded |

A scope master key is **32 random bytes, generated once and never derived**.
That is what makes a crypto-shred honest: destroying every copy of the wrapping
destroys the key. A key derived from the scope's id could be recomputed forever
by anyone holding the root, and deleting its row would delete a memo rather
than a secret.

This is the **material-source** shape, and it is the one this guide builds. A
**keyring-backed** provider - `Encryptor.Provider.Kms` - does not have level 2
in your store at all: the wrapping key stays inside AWS KMS, so dropping a
version from `decryption_keys/2` hides the data from this vault without
shredding anything, and the shred is `ScheduleKeyDeletion` on the scope's KMS
key, irreversible once its pending-deletion window elapses. ADR-0008 decision 4
states the difference row by row and the runbook reproduces its table under
["The shred and the rotate, per key
shape"](rotation-runbook.md#the-shred-and-the-rotate-per-key-shape). Read it
before you promise anyone a shred on that path.

### Provision two root secrets at install, holding the same bytes

**Do this before you write a single scope key.** It is the single most
important step in this guide, and the reason for it is that skipping it leaves
a deployment one copy-paste away from an unrecoverable mistake later.

A deployment holds **two** root secrets:

| Secret | Expands the label | Lifecycle |
|---|---|---|
| the **reference root** | `"encryptor/v1/scope-ref"` | pinned at generation 1, **never rotated** |
| the **wrapping root** | `"encryptor/v1/root-wrap"` | rotated by procedure P1 |

At install, generate one 32-byte value and write it into **both** secrets:

```bash
# Once, at install. The SAME bytes into both.
ROOT=$(openssl rand -base64 32)
export MY_APP_WRAPPING_ROOT_KEY="$ROOT"
export MY_APP_REFERENCE_ROOT_KEY="$ROOT"
```

The two hold identical bytes until the first root rotation, at which point the
wrapping root changes and the reference root does not.

The reason to create both on day one, equal, is that the alternative is worse.
If a deployment ships with one root secret, then the first root rotation has to
begin by copying the current root into a newly created reference-root secret
(procedure P1, step 0). That step looks like a no-op and is not: generating a
fresh value there instead of copying **changes every scope reference in the
deployment**, orphaning every stored key name and every message header already
written, for every scope, with no way back except restoring the original root
material. ADR-0005 calls it "the most destructive-looking no-op in the record".

A deployment that provisions both secrets at install, equal, never performs
step 0 and cannot get it wrong. That is ADR-0005 open question 5's answer, and
this guide is where it is enforced.

Two further rules follow:

- **Never rotate the reference root.** Every stored key name and every written
  message header carries a reference derived from it. It is effectively
  permanent from the first message onward.
- **Store them as two separate secrets from the start**, with two names, even
  while they hold the same value. A single secret read twice is a single secret
  that will be rotated once.

### The root vault

The root vault's only job is to wrap and unwrap scope keys. It is an ordinary
`Encryptor.Vault`, configured `:single`, `cache: false`, and holding **the
wrapping subkey** rather than the root itself:

```elixir
defmodule MyApp.RootVault do
  use Encryptor.Vault, otp_app: :my_app

  @impl true
  def init(config) do
    wrapping_root = Base.decode64!(System.fetch_env!("MY_APP_WRAPPING_ROOT_KEY"))

    {:ok,
     Keyword.put(config, :provider,
       {Encryptor.Provider.Static,
        key: Encryptor.Envelope.root_subkey(wrapping_root, "root-wrap"),
        namespace: "encryptor-root",
        name: "r/v1"})}
  end
end
```

```elixir
# config/config.exs
config :my_app, MyApp.RootVault,
  context_profile: :single,
  algorithm_suite_id: 0x0478,
  cache: false
```

`Encryptor.Envelope.root_subkey/2` is an HKDF expansion under
`"encryptor/v1/<purpose>"`. Passing the root material through it - rather than
using the root directly - is what lets the wrapping subkey rotate later while
every stored scope reference stays valid (ADR-0003 decision 6).

Two constraints on a root vault, and both are load-bearing:

- **`cache: false`.** Provisioning is rare, so a second cache here would hold
  the root's own data keys in memory for no measurable benefit.
- **A `Static` provider, never a store-backed one.** A root vault whose
  provider reads from the store it is used to unwrap would be a genuine cycle,
  and it would recurse or deadlock rather than fail cleanly.

### Onboarding a merchant

```elixir
reference_root = Base.decode64!(System.fetch_env!("MY_APP_REFERENCE_ROOT_KEY"))
# "scope-ref" is a pinned v2 wire constant: the purpose the reference subkey
# is derived under (ADR-0009 Amendment A).
reference_subkey = Encryptor.Envelope.root_subkey(reference_root, "scope-ref")

{:ok, wrapped} =
  Encryptor.Envelope.provision(MyApp.RootVault, merchant.id,
    reference_subkey: reference_subkey,
    namespace: "acme-merchant"
  )

{:ok, _row} = MyApp.MerchantKeys.insert(wrapped)
```

`provision/3` mints 32 bytes from the CSPRNG, wraps them into an ordinary
`Encryptor` message under the root vault, and returns an
`Encryptor.Envelope.WrappedKey` with six fields: `scope_ref`, `version`,
`namespace`, `name`, `bits` and `wrapped`.

**The plaintext key never leaves that function.** There is no function in this
package that returns a bare scope master key as a binary. That holds for the
root vault's own doors too: its `decrypt/2` and `rekey/2` refuse a wrapping
with `:decrypt_failed`, and a wrapping is read with `Encryptor.Envelope.unwrap/2`
and rotated with `Encryptor.Envelope.rewrap/2`.

`MyApp.MerchantKeys` is yours. **This package defines no storage** - no table,
no migration, no repo, no transaction - and no function here takes one. The
Ecto schema, its migration, and a store-backed provider are
[`encryptor_ecto`](https://github.com/riddler/encryptor_ecto)'s.

The wrapping carries a package-owned encryption context binding it to one
purpose, one scope reference, one version and one namespace. A wrapping copied
into another merchant's row does not unwrap; nor does one copied between
versions. You cannot set that context and you cannot suppress it: passing
`:encryption_context` to `provision/3` is `{:reserved_context_key, key}`.

### Resolving a merchant's key

Your provider unwraps a stored row into a descriptor. `unwrap/2` returns an
`%Encryptor.Key.Aes{}`, never a binary:

```elixir
{:ok, %Encryptor.Key.Aes{} = descriptor} =
  Encryptor.Envelope.unwrap(MyApp.RootVault, row)
```

Resolution **never provisions**. A selector with no live key is
`{:unknown_key, selector}`, full stop. A provider that lazily minted a key on
first use would mean a typo in a merchant id silently creates a key, that two
concurrent requests can mint two keys for one merchant, and that the first
encrypt after a deploy performs a write on the read path.

### The scoped vault

```elixir
defmodule MyApp.MerchantVault do
  use Encryptor.Vault, otp_app: :my_app

  @impl true
  def init(config) do
    reference_root = Base.decode64!(System.fetch_env!("MY_APP_REFERENCE_ROOT_KEY"))

    {:ok,
     config
     |> Keyword.put(:reference_subkey,
       Encryptor.Envelope.root_subkey(reference_root, "scope-ref"))
     |> Keyword.put(:provider, {MyApp.MerchantKeyProvider, root_vault: MyApp.RootVault})}
  end
end
```

```elixir
# config/config.exs
config :my_app, MyApp.MerchantVault,
  context_profile: :scoped,
  algorithm_suite_id: 0x0478,
  required_context: ["table", "column"],
  cache: false
```

`:reference_subkey` is key material, so it comes through `init/1` like every
other secret - and it is on the list `use` refuses at compile time.

A `:scoped` vault takes the scope as `key:` on every call, and derives the
scope reference and its context pair itself:

```elixir
{:ok, ciphertext} =
  MyApp.MerchantVault.encrypt(card_number,
    key: merchant.id,
    encryption_context: %{"table" => "payment_methods", "column" => "number"}
  )
```

The pair's key is `"scope_ref"`. It is authenticated data bound into every
message, so it is a constant rather than a name that follows the API: a
message whose header stores it (one written on `aws_encryption_sdk` 1.0.x)
stores it under `"scope_ref"`, and `Encryptor.Context.scope_ref_key/0`
returns it. On the 1.1 engine it is required, so it is bound without being
stored, and `describe/1` does not show it. [Choosing the
scope](choosing-the-scope.md#scope-and-the-spellings-that-stay) tables every
spelling pinned the same way.

You never pass the reference yourself. `"scope_ref"`, `"scope_id"` and
`"tenant_id"` are all refused from a caller on a scoped vault: `key:` is the
whole of per-scope routing, and a scope named twice is a scope that can
disagree with itself. (`"tenant_id"` stays refused because a host that
followed the 0.4 docs may still send it, and `"tenant_ref"`, the retired
spelling of the reference key, is refused on every vault.)

The reference is a **keyed** derivation, not a hash:

```
scope_ref =
  Base.url_encode64(
    binary_part(HMAC-SHA256(reference_subkey, selector), 0, 16),
    padding: false
  )
```

It is stable, so the same merchant always resolves to the same reference. It is
unguessable without the subkey, so a header discloses that two ciphertexts
belong to the same merchant without disclosing which merchant. An unkeyed hash
of a short id or a small integer would not - the identifier space is guessable
by anyone who thinks to try it.

The output is public and travels in the clear. The **input** is secret and
never reaches a message, a log line, or a failure report.

### Pinning the reference subkey with a known-answer check

Optional, and worth doing on any fleet with more than one node.

A node deployed with the wrong reference subkey does not fail loudly. It writes
messages no correct reader can open, and fails every correct message as
`:decrypt_failed` - which looks exactly like corruption, and is discovered at
decrypt time, when the reference subkey is already effectively permanent.

Compute the value once, from the reference subkey the deployment was
provisioned with:

```elixir
Encryptor.Vault.Config.known_answer(reference_subkey)
#=> "2Kk...", 22 characters
```

Then pin it:

```elixir
config :my_app, MyApp.MerchantVault,
  context_profile: :scoped,
  reference_check: "2Kk..."
```

Every node now refuses to start unless its subkey reproduces that value. The
value is not secret - it is the same shape as a scope reference, which travels in
the clear in every header - so it belongs in config rather than in a secret.

## What the vault refuses, and why

A quick index of the failures you are most likely to meet first. Every one is
an `{:error, %Encryptor.Error{reason: ...}}` from a closed vocabulary; the
package never rescues an exception into an error tuple.

| You did | You get |
|---|---|
| put key material in `use` options | `ArgumentError` **at compile time** |
| start a vault with no `:provider` or no `:context_profile` | `{:missing_config, [:provider]}` |
| configure `cache:` without `:max_age` | `{:missing_config, [:cache, :max_age]}` |
| set `commitment_policy: :forbid_encrypt_allow_decrypt` | `{:invalid_config, :commitment_policy, :forbidden}` |
| set `max_encrypted_data_keys: nil` | `{:invalid_config, :max_encrypted_data_keys, :unlimited}` |
| call a `:scoped` vault without `key:` | `{:invalid_selector, :default}` |
| pass `key:` to a `:single` vault | `{:invalid_selector, "..."}` |
| pass `"scope_ref"` in `:encryption_context`, or `"scope_id"` on a `:scoped` vault | `{:reserved_context_key, "scope_ref"}` or `{:reserved_context_key, "scope_id"}` |
| omit a key named in `:required_context` | `{:missing_required_context_keys, [...]}` |
| call a vault that is not running | `{:vault_not_started, MyApp.Vault}` |
| anything at all on the decrypt side that depends on the message | `:decrypt_failed` |

That last row is deliberate and it is not laziness. A wrong key, a corrupted
message, a context mismatch and a truncated blob all collapse to one reason,
because a decrypt path that distinguishes them is a decryption oracle. The
engine's own term is carried in the error's `:engine` field for an operator to
read; it is never matched on.

## Reading a stored message

`Encryptor.Message.describe/1` parses a message header with no key and no
vault:

```elixir
{:ok, info} = Encryptor.Message.describe(ciphertext)
info.encryption_context     #=> %{}
info.algorithm_suite_id     #=> 1144
info.committed?             #=> true
info.encrypted_data_keys    #=> [%{provider_id: "acme-merchant", key_name: "s/<ref>/v1"}]
```

`encryption_context` is what the header stores: the pairs the vault does not
require. A required pair is bound to the message without being stored, so it
is not there (a message written on `aws_encryption_sdk` 1.0.x stored it too).

**The return is an unverified claim.** The header authentication tag is not
checked - checking it needs the data key - so every field is what whoever wrote
the bytes says. Use it for support tooling and for a migration that needs to
know which key version wrote a row. Never make an authorization or routing
decision on it: a host that reads the `"scope_ref"` pair out of a header and
shows the row to that scope has built an access check out of an attacker-editable field.

## Where to go next

- **[Secrets at start](secrets-at-start.md)** - the `init/1` pattern in full:
  sourcing the key from the environment or a secrets manager, refusing to boot
  without it, and why a provider never reads the environment itself.
- **[Choosing the scope](choosing-the-scope.md)** - what the `:key` selector
  names, how to choose the boundary it draws, and the rotate/suspend/shred verbs
  that act on one. Read it before you draw the boundary, not after.
- **[The rotation runbook](rotation-runbook.md)** - the five operator
  procedures, what each one destroys, the one step that cannot be undone, and
  how the shred and the rotate read per key shape. Read it before you need it;
  two of the five procedures are irreversible.
- **The decision records** in `docs/adr/` - ADR-0001 (the vault layer),
  ADR-0002 (key providers), ADR-0003 (the per-scope envelope), ADR-0004 (the
  encryption context), ADR-0005 (rotation and crypto-shred, amended with
  suspend), ADR-0007 (the GCP wrap-provider), ADR-0008 (AWS KMS as the
  keyring-backed shape), ADR-0009 (the scope, and with its Amendment A the v2
  spellings the package writes).
- **[`encryptor_ecto`](https://github.com/riddler/encryptor_ecto)** - the Ecto
  types, the wrapped-key schema and its migration, and the re-encryption
  migrator. It supplies `table` and `column` from its declared values and
  enforces nothing; enforcement is your vault's `required_context`, because two
  schemas sharing a vault must not be able to disagree about how strictly their
  rows are bound.
