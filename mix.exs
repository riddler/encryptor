defmodule Encryptor.MixProject do
  use Mix.Project

  @version "0.10.0"
  @source_url "https://github.com/riddler/encryptor"

  def project do
    [
      app: :encryptor,
      version: @version,
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      # ADR-0003 amendment B decision 5: a compile warning about an optional
      # module is exactly the warning an optional dependency is supposed to
      # produce, and exactly the one that trains a reader to ignore warnings.
      # `Encryptor.Kdf.slow_hash/3` checks for the module at runtime instead,
      # and so does `Encryptor.Provider.Kms.init/1` for the engine's shipped
      # KMS client - which the engine itself compiles only when the host has
      # added `:ex_aws_kms` (ADR-0008 decision 9).
      xref: [exclude: [Argon2.Base, AwsEncryptionSdk.Keyring.KmsClient.ExAws, Goth]],
      name: "Encryptor",
      description:
        "Ergonomic envelope encryption for Elixir - vault module, pluggable key providers, per-tenant keys",
      source_url: @source_url,
      docs: docs(),
      package: package(),
      test_coverage: [tool: ExCoveralls],
      dialyzer: [plt_add_apps: [:ex_unit]],
      preferred_cli_env: [
        coveralls: :test,
        "coveralls.detail": :test,
        "coveralls.html": :test
      ]
    ]
  end

  def application do
    [
      extra_applications: [:logger]
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  # Hexdocs configuration. These paths are read off the publisher's disk at
  # `mix docs` time and need no entry in package()'s files: list - the docs
  # tarball hexdocs hosts is built separately from the package tarball
  # `mix deps.get` fetches.
  defp docs do
    [
      name: "Encryptor",
      source_ref: "v#{@version}",
      canonical: "https://hexdocs.pm/encryptor",
      source_url: @source_url,
      main: "readme",
      # The README and the CHANGELOG stay ungrouped at the top; every other
      # page sits in exactly one group, named by the kind of page it is. The
      # guides/ folder keeps its name, so the groups list files, not folders.
      extras: [
        "README.md",
        "CHANGELOG.md",
        "guides/getting-started.md",
        "guides/secrets-at-start.md",
        "guides/rotation-runbook.md",
        "guides/choosing-the-scope.md",
        "docs/explanation/security-model.md",
        "docs/explanation/threat-model.md",
        "docs/reviews/261006-adversarial-review.md"
      ],
      groups_for_extras: [
        Tutorials: ["guides/getting-started.md"],
        "How-to guides": [
          "guides/secrets-at-start.md",
          "guides/rotation-runbook.md"
        ],
        Explanation: [
          "guides/choosing-the-scope.md",
          "docs/explanation/security-model.md",
          "docs/explanation/threat-model.md"
        ],
        Reviews: ["docs/reviews/261006-adversarial-review.md"]
      ],
      # The review ledger names the internal modules a finding was found in
      # (`@moduledoc false` ones among them), as the CHANGELOG names past
      # releases' functions; neither has a page to link to.
      skip_undefined_reference_warnings_on: [
        "CHANGELOG.md",
        "docs/reviews/261006-adversarial-review.md"
      ],
      # Names the guides and README print as code on purpose but that have
      # no page to link to, so ExDoc renders them as plain code rather than
      # warning. `Encryptor.Envelope.tenant_ref/2` is the 0.4 name the
      # upgrade notes tell a reader to rename (it is `scope_ref/2` now). The
      # three suspension internals are `@moduledoc false` / `@doc false`, and
      # the rotation runbook cites them as the code behind its table. Each
      # term is exact: any other reference that resolves nowhere still warns.
      skip_code_autolink_to: [
        "Encryptor.Envelope.tenant_ref/2",
        "Encryptor.Vault.Suspension.create/1",
        "Encryptor.Vault.Suspension.suspended?/2",
        "Encryptor.Vault.Suspension.Refresher"
      ]
    ]
  end

  defp package do
    [
      name: "encryptor",
      licenses: ["Apache-2.0"],
      # The guides and the docs pages are here for the README, not for
      # hexdocs: hex.pm renders the README from this tarball, so every file
      # it links to relatively has to ship in it too, or the link answers
      # 404 on the package page.
      files: ~w(
        lib
        mix.exs
        README.md
        LICENSE
        CHANGELOG.md
        guides/getting-started.md
        guides/secrets-at-start.md
        guides/choosing-the-scope.md
        guides/rotation-runbook.md
        docs/explanation/security-model.md
        docs/explanation/threat-model.md
        docs/reviews/261006-adversarial-review.md
      ),
      links: %{
        "GitHub" => @source_url,
        "Changelog" => "#{@source_url}/blob/main/CHANGELOG.md"
      }
    ]
  end

  defp deps do
    [
      {:aws_encryption_sdk, "~> 1.1"},

      # Hard runtime dependency, deliberately not optional (ADR-0006 decision
      # 1). An optional telemetry dependency buys two builds with different
      # observability, and the un-observed one is the build in production at
      # three in the morning. `:telemetry` has no dependencies of its own and
      # brings no AWS, HTTP or XML library with it.
      {:telemetry, "~> 1.3"},

      # Optional: only a host whose vaults declare `:slow_hash` carries the
      # NIF (ADR-0003 amendment B decision 5).
      {:argon2_elixir, "~> 4.0", optional: true},

      # Optional: only a host running `Encryptor.Provider.GcpKms` carries a
      # token server for Application Default Credentials (ADR-0007 decision
      # 9). The HTTP client is deliberately not a dependency at all - the
      # provider takes the host's own module, because this package will not
      # pick between finch, req and hackney for a host that already runs one.
      {:goth, "~> 1.4", optional: true},

      # Dev / test
      {:ex_quality, "~> 0.16", only: :dev, runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:excoveralls, "~> 0.18", only: :test},
      {:ex_doc, "~> 0.40", only: :dev, runtime: false}
    ]
  end
end
