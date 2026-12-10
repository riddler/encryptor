defmodule Encryptor.Provider.GcpKms.UnwrapCacheTest do
  @moduledoc """
  ADR-0012: the GCP KMS provider's bounded, per-node cache of unwrapped scope
  keys, tested as a process on its own.

  Time is an argument everywhere here: every cache starts with
  `sweep_interval: :infinity`, and expiry is crossed by passing a later `now`,
  never by sleeping or reading a real clock.
  """

  use ExUnit.Case, async: true

  import ExUnit.CaptureLog

  alias Encryptor.GcpKmsCase
  alias Encryptor.Provider.GcpKms
  alias Encryptor.Provider.GcpKms.UnwrapCache
  alias Encryptor.Vault.Reference

  # A fixture key; key-shaped, so it never reaches an assertion message.
  @m1 <<7::256>>
  @m2 <<9::256>>
  @w1 "wrapped-bytes-one"
  @w2 "wrapped-bytes-two"

  @events [
    [:encryptor, :unwrap_cache, :evicted],
    [:encryptor, :unwrap_cache, :cleared]
  ]

  setup do
    state = GcpKmsCase.state()
    other_ring = GcpKmsCase.state(key_ring: "other-ring")
    ref_42 = Reference.derive(GcpKmsCase.subkey(), "scope-42")
    ref_43 = Reference.derive(GcpKmsCase.subkey(), "scope-43")
    n1 = GcpKms.crypto_key_name(state, "scope-42")

    %{
      ref_42: ref_42,
      ref_43: ref_43,
      k1: {ref_42, 1, "encryptor-scope", n1, :crypto.hash(:sha256, @w1)},
      k1b: {ref_42, 2, "encryptor-scope", n1, :crypto.hash(:sha256, @w1)},
      k2:
        {ref_43, 1, "encryptor-scope", GcpKms.crypto_key_name(state, "scope-43"),
         :crypto.hash(:sha256, @w2)},
      k3: {ref_42, 3, "encryptor-scope", n1, :crypto.hash(:sha256, @w2)},
      n1_other_ring: GcpKms.crypto_key_name(other_ring, "scope-42")
    }
  end

  defp unique_name, do: :"enc_unwrap_cache_#{System.unique_integer([:positive])}"

  defp start_cache(opts \\ []) do
    name = Keyword.get(opts, :name, unique_name())

    opts =
      Keyword.merge([max_age: 60, max_entries: 2, sweep_interval: :infinity], opts)
      |> Keyword.put(:name, name)

    pid = start_supervised!({UnwrapCache, opts})

    {name, pid}
  end

  # One handler per event name, forwarding only this test's cache's events:
  # the handler table is global, and this file runs async.
  defp capture(name) do
    parent = self()
    id = "enc-b8vs-#{System.unique_integer([:positive])}"

    Enum.each(@events, fn event ->
      handler_id = {id, event}

      :telemetry.attach(
        handler_id,
        event,
        &__MODULE__.forward/4,
        {parent, name}
      )

      on_exit(fn -> :telemetry.detach(handler_id) end)
    end)
  end

  @doc false
  def forward(event, measurements, %{cache: name} = metadata, {parent, name}),
    do: send(parent, {:telemetry, event, measurements, metadata})

  def forward(_event, _measurements, _metadata, _config), do: :ok

  defp absent, do: unique_name()

  describe "start_link/1" do
    # sabotage: answered :bypass from fetch/3 unconditionally - red, because
    # a started cache must answer its own lookups.
    test "starts under a name with both bounds", %{k1: k1} do
      {name, pid} = start_cache()

      assert is_pid(pid)
      assert UnwrapCache.fetch(name, k1, 0) == :miss
    end

    # sabotage: defaulted max_age to 60 when absent - red; ADR-0012 decision
    # 4 gives neither bound a default.
    test "refuses a missing max_age and starts no process" do
      name = unique_name()

      assert {:error, {:missing_config, [:unwrap_cache, :max_age]}} =
               UnwrapCache.start_link(name: name, max_entries: 2)

      assert Process.whereis(name) == nil
    end

    # sabotage: defaulted max_entries to 4_096 when absent - red.
    test "refuses a missing max_entries" do
      assert {:error, {:missing_config, [:unwrap_cache, :max_entries]}} =
               UnwrapCache.start_link(name: unique_name(), max_age: 60)
    end

    # sabotage: let positive?/1 accept zero - red on the first two cases.
    test "refuses a non-positive or non-integer bound" do
      name = unique_name()

      assert {:error, {:invalid_config, :unwrap_cache, :max_age}} =
               UnwrapCache.start_link(name: name, max_age: 0, max_entries: 2)

      assert {:error, {:invalid_config, :unwrap_cache, :max_entries}} =
               UnwrapCache.start_link(name: name, max_age: 60, max_entries: 0)

      assert {:error, {:invalid_config, :unwrap_cache, :max_age}} =
               UnwrapCache.start_link(name: name, max_age: 1.5, max_entries: 2)

      assert {:error, {:invalid_config, :unwrap_cache, :sweep_interval}} =
               UnwrapCache.start_link(name: name, max_age: 60, max_entries: 2, sweep_interval: 0)
    end

    # sabotage: checked :clock with is_function/1 rather than at arity 0 -
    # red on the one-argument clock.
    test "refuses a name that is not an atom, and a clock that is not a zero-arity function" do
      assert {:error, {:invalid_config, :unwrap_cache, :name}} =
               UnwrapCache.start_link(name: "cache", max_age: 60, max_entries: 2)

      assert {:error, {:invalid_config, :unwrap_cache, :clock}} =
               UnwrapCache.start_link(
                 name: unique_name(),
                 max_age: 60,
                 max_entries: 2,
                 clock: :now
               )

      assert {:error, {:invalid_config, :unwrap_cache, :clock}} =
               UnwrapCache.start_link(
                 name: unique_name(),
                 max_age: 60,
                 max_entries: 2,
                 clock: fn _arg -> 0 end
               )
    end

    # sabotage: made the table a :named_table under the module's name - red,
    # the second cache cannot start beside the first.
    test "two caches share nothing", %{k1: k1} do
      {a, _pid} = start_cache()
      b = unique_name()
      opts = [name: b, max_age: 60, max_entries: 2, sweep_interval: :infinity]

      assert {:ok, _pid} = start_supervised({UnwrapCache, opts})

      :ok = UnwrapCache.put(a, k1, @m1, 0)

      assert UnwrapCache.fetch(b, k1, 0) == :miss
      assert {:ok, _material} = UnwrapCache.fetch(a, k1, 0)
    end

    # sabotage: made the table :protected - red, because any process on the
    # node could then read every unwrapped scope key with :ets.lookup/2.
    test "the table is private to the owner", %{k1: k1} do
      {name, pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 0)
      %{table: table} = :sys.get_state(pid)

      assert :ets.info(table, :protection) == :private
      assert_raise ArgumentError, fn -> :ets.lookup(table, k1) end
    end
  end

  describe "fetch/3" do
    # sabotage: the owner answered :miss for a fresh entry - red.
    test "a fresh entry is served", %{k1: k1} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 1_000)

      assert UnwrapCache.fetch(name, k1, 1_000) == {:ok, @m1}
    end

    # sabotage: compared age <= max_age_ms - 1_000 - red, the last served
    # millisecond is 60_999 after an unwrap at 1_000.
    test "is served one millisecond before max_age", %{k1: k1} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 1_000)

      assert UnwrapCache.fetch(name, k1, 60_999) == {:ok, @m1}
    end

    # sabotage: fresh?/3 ignored the age (always true) - red; compared
    # age <= max_age_ms - red, an entry was served at exactly max_age.
    test "is expired at exactly max_age, and the entry is deleted", %{k1: k1} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 1_000)

      assert UnwrapCache.fetch(name, k1, 61_000) == :miss
      assert UnwrapCache.size(name) == 0
    end

    # sabotage: fresh?/3 ignored the age (always true) - red.
    test "is expired long after", %{k1: k1} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 1_000)

      assert UnwrapCache.fetch(name, k1, 3_600_000) == :miss
    end

    # sabotage: the owner answered :bypass for an absent key - red.
    test "an absent key is a miss", %{k1: k1} do
      {name, _pid} = start_cache()

      assert UnwrapCache.fetch(name, k1, 0) == :miss
    end

    # sabotage: looked entries up by the key with its version element
    # dropped (a match on {ref, :_, ns, name, digest}) - red.
    test "a different version is a different entry", %{k1: k1} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 0)

      assert UnwrapCache.fetch(name, put_elem(k1, 1, 2), 0) == :miss
    end

    # sabotage: the owner looked entries up by version alone - red.
    test "a different wrapped digest is a different entry", %{k1: k1} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 0)

      assert UnwrapCache.fetch(name, put_elem(k1, 4, :crypto.hash(:sha256, @w2)), 0) == :miss
    end

    # sabotage: the owner looked entries up by scope reference alone - red.
    test "another scope, or another resource name, is a different entry", %{
      k1: k1,
      ref_43: ref_43,
      n1_other_ring: n1_other_ring
    } do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 0)

      assert UnwrapCache.fetch(name, put_elem(k1, 0, ref_43), 0) == :miss
      assert UnwrapCache.fetch(name, put_elem(k1, 3, n1_other_ring), 0) == :miss
    end

    # sabotage: dropped the age >= 0 lower bound from fresh?/3 - red, a key
    # was served to a clock that ran backwards.
    test "a clock that ran backwards never serves, and deletes the entry", %{k1: k1} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 100_000)

      assert UnwrapCache.fetch(name, k1, 99_999) == :miss
      assert UnwrapCache.size(name) == 0
    end

    # sabotage: removed the catch from fetch/3 - red, the call exits with
    # :noproc instead of answering :bypass.
    test "answers :bypass when the owner is not running", %{k1: k1} do
      assert no_exit(fn -> UnwrapCache.fetch(absent(), k1, 0) end) == :bypass
    end
  end

  describe "put/4" do
    # sabotage: the owner answered :miss for a fresh entry - red.
    test "stores under the bound", %{k1: k1} do
      {name, _pid} = start_cache()

      assert UnwrapCache.put(name, k1, @m1, 0) == :ok
      assert UnwrapCache.fetch(name, k1, 0) == {:ok, @m1}
    end

    # sabotage: evicted the oldest before trying the expired - red, the
    # event's reason is :capacity, not :expired.
    test "at the bound, expired entries go first", %{k1: k1, k2: k2, k3: k3} do
      {name, _pid} = start_cache()
      capture(name)

      :ok = UnwrapCache.put(name, k1, @m1, 0)
      :ok = UnwrapCache.put(name, k2, @m2, 50_000)
      :ok = UnwrapCache.put(name, k3, @m1, 61_000)

      assert UnwrapCache.fetch(name, k1, 61_000) == :miss
      assert UnwrapCache.fetch(name, k2, 61_000) == {:ok, @m2}
      assert UnwrapCache.fetch(name, k3, 61_000) == {:ok, @m1}

      assert_received {:telemetry, [:encryptor, :unwrap_cache, :evicted], %{count: 1},
                       %{reason: :expired}}

      refute_received {:telemetry, [:encryptor, :unwrap_cache, :evicted], _m, _md}
    end

    # sabotage: skipped make_room/2 (the bound not enforced) - red, K1 stays
    # and no event fires.
    test "at the bound with nothing expired, the oldest goes", %{k1: k1, k2: k2, k3: k3} do
      {name, _pid} = start_cache()
      capture(name)

      :ok = UnwrapCache.put(name, k1, @m1, 0)
      :ok = UnwrapCache.put(name, k2, @m2, 10)
      :ok = UnwrapCache.put(name, k3, @m1, 20)

      assert UnwrapCache.fetch(name, k1, 20) == :miss
      assert UnwrapCache.fetch(name, k2, 20) == {:ok, @m2}
      assert UnwrapCache.fetch(name, k3, 20) == {:ok, @m1}

      assert_received {:telemetry, [:encryptor, :unwrap_cache, :evicted], %{count: 1},
                       %{reason: :capacity}}
    end

    # sabotage: skipped make_room/2 - red, the size passes 2.
    test "the count never passes the bound", %{ref_42: ref_42} do
      {name, _pid} = start_cache()

      for n <- 0..99 do
        key = {ref_42, n + 1, "encryptor-scope", "name", :crypto.hash(:sha256, "w")}
        :ok = UnwrapCache.put(name, key, @m1, n)

        assert UnwrapCache.size(name) <= 2
      end
    end

    # sabotage: inserted with :ets.insert_new/2 - red, the old time is kept
    # and the entry expires at 60_000.
    test "a re-put replaces the time and keeps one entry", %{k1: k1} do
      {name, _pid} = start_cache()

      :ok = UnwrapCache.put(name, k1, @m1, 0)
      :ok = UnwrapCache.put(name, k1, @m1, 30_000)

      assert UnwrapCache.fetch(name, k1, 80_000) == {:ok, @m1}
      assert UnwrapCache.size(name) == 1
    end

    # sabotage: removed the catch from put/4 - red, the call exits.
    test "answers :ok and stores nothing when the owner is not running", %{k1: k1} do
      assert no_exit(fn -> UnwrapCache.put(absent(), k1, @m1, 0) end) == :ok
    end
  end

  describe "sweep/2" do
    # sabotage: expire/2 kept every entry - red.
    test "removes the expired and keeps the fresh", %{k1: k1, k2: k2} do
      {name, _pid} = start_cache()
      capture(name)

      :ok = UnwrapCache.put(name, k1, @m1, 0)
      :ok = UnwrapCache.put(name, k2, @m2, 30_000)

      assert UnwrapCache.sweep(name, 60_000) == {:ok, 1}
      assert UnwrapCache.fetch(name, k1, 60_000) == :miss
      assert UnwrapCache.fetch(name, k2, 60_000) == {:ok, @m2}

      assert_received {:telemetry, [:encryptor, :unwrap_cache, :evicted], %{count: 1},
                       %{reason: :expired}}
    end

    # sabotage: emitted :evicted with count 0 - red.
    test "with nothing expired deletes nothing and emits nothing", %{k1: k1} do
      {name, _pid} = start_cache()
      capture(name)
      :ok = UnwrapCache.put(name, k1, @m1, 0)

      assert UnwrapCache.sweep(name, 1) == {:ok, 0}
      refute_received {:telemetry, _event, _m, _md}
    end

    # sabotage: the :sweep message read 0 instead of the owner's clock - red.
    test "the owner's timer message sweeps by the owner's clock", %{k1: k1} do
      {name, pid} = start_cache(clock: fn -> 61_000 end)
      :ok = UnwrapCache.put(name, k1, @m1, 0)

      send(pid, :sweep)

      assert UnwrapCache.size(name) == 0
    end

    # sabotage: let the dead owner's exit through - red, the call exits.
    test "answers {:ok, 0} when the owner is not running" do
      assert no_exit(fn -> UnwrapCache.sweep(absent(), 0) end) == {:ok, 0}
    end
  end

  describe "clear/2" do
    # sabotage: matched version 1 only in delete_target/2's select pattern -
    # red, K1b (version 2) survives the clear.
    test "authorized use: clears every version of one scope and nothing else", %{
      k1: k1,
      k1b: k1b,
      k2: k2,
      ref_42: ref_42
    } do
      {name, _pid} = start_cache(max_entries: 10)
      capture(name)

      for key <- [k1, k1b], do: :ok = UnwrapCache.put(name, key, @m1, 0)
      :ok = UnwrapCache.put(name, k2, @m2, 0)

      assert UnwrapCache.clear(name, ref_42) == {:ok, 2}
      assert UnwrapCache.fetch(name, k1, 0) == :miss
      assert UnwrapCache.fetch(name, k1b, 0) == :miss

      assert_received {:telemetry, [:encryptor, :unwrap_cache, :cleared], %{count: 2},
                       %{target: :scope}}
    end

    # sabotage: delete_target/2 ignored the scope and cleared all - red.
    test "other scope: clearing one scope leaves another warm", %{
      k1: k1,
      k2: k2,
      ref_42: ref_42
    } do
      {name, _pid} = start_cache()

      :ok = UnwrapCache.put(name, k1, @m1, 0)
      :ok = UnwrapCache.put(name, k2, @m2, 0)
      {:ok, 1} = UnwrapCache.clear(name, ref_42)

      assert UnwrapCache.fetch(name, k2, 0) == {:ok, @m2}
    end

    # The library ships no authorization (ADR-0012 Amendment A): this pins
    # that no caller check exists for a host to assume, and that the answer
    # is a bare count.
    # sabotage: answered {:ok, count, entries} from handle_call({:clear, _}) -
    # red, the answer carries more than a count.
    test "no caller check, and no material in the answer", %{k1: k1, k1b: k1b, ref_42: ref_42} do
      {name, _pid} = start_cache()
      for key <- [k1, k1b], do: :ok = UnwrapCache.put(name, key, @m1, 0)

      answer = Task.await(Task.async(fn -> UnwrapCache.clear(name, ref_42) end))

      assert answer == {:ok, 2}
    end

    # sabotage: delete_target(table, :all) answered 0 - red.
    test "clears all", %{k1: k1, k1b: k1b, k2: k2} do
      {name, _pid} = start_cache(max_entries: 10)
      capture(name)
      for key <- [k1, k1b, k2], do: :ok = UnwrapCache.put(name, key, @m1, 0)

      assert UnwrapCache.clear(name, :all) == {:ok, 3}
      assert UnwrapCache.size(name) == 0

      assert_received {:telemetry, [:encryptor, :unwrap_cache, :cleared], %{count: 3},
                       %{target: :all}}
    end

    # sabotage: emitted :cleared with count 0 - red.
    test "a scope with no entry answers zero and emits nothing", %{ref_42: ref_42} do
      {name, _pid} = start_cache()
      capture(name)

      assert UnwrapCache.clear(name, ref_42) == {:ok, 0}
      refute_received {:telemetry, _event, _m, _md}
    end

    # sabotage: let the dead owner's exit through - red, the call exits.
    test "answers {:ok, 0} when the owner is not running", %{ref_42: ref_42} do
      assert no_exit(fn -> UnwrapCache.clear(absent(), ref_42) end) == {:ok, 0}
    end

    # sabotage: widened clear/2's guard to any term - red, an integer target
    # reaches the owner and clears nothing silently.
    test "refuses a target that is neither a binary nor :all", %{k1: k1} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 0)

      assert UnwrapCache.clear(name, 42) == {:error, {:invalid_config, :unwrap_cache, :target}}
      assert UnwrapCache.size(name) == 1
    end
  end

  describe "clear_cluster/3" do
    # sabotage: left this node out of the default node list - red.
    test "with no peers, clears this node", %{k1: k1, ref_42: ref_42} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 0)

      assert UnwrapCache.clear_cluster(name, ref_42) ==
               {:ok, %{cleared: [node()], failed: []}}

      assert UnwrapCache.fetch(name, k1, 0) == :miss
    end

    # sabotage: answered failed: [] whatever the remotes said - red.
    test "an unreachable node is named, not hidden", %{k1: k1, ref_42: ref_42} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 0)

      assert UnwrapCache.clear_cluster(name, ref_42,
               nodes: [node(), :gone@nowhere],
               timeout: 500
             ) == {:ok, %{cleared: [node()], failed: [:gone@nowhere]}}

      assert UnwrapCache.fetch(name, k1, 0) == :miss
    end

    # sabotage: answered failed: [] whatever the remotes said - red; skipped
    # the local clear when node() was not first in the list - red.
    test "the local clear happens even when every remote fails", %{k1: k1, ref_42: ref_42} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 0)

      assert {:ok, %{cleared: [local], failed: [:gone@nowhere]}} =
               UnwrapCache.clear_cluster(name, ref_42,
                 nodes: [:gone@nowhere, node()],
                 timeout: 500
               )

      assert local == node()
      assert UnwrapCache.fetch(name, k1, 0) == :miss
    end

    # sabotage: counted a refused clear as cleared - red.
    test "a target clear/2 refuses fails on every listed node" do
      {name, _pid} = start_cache()

      assert UnwrapCache.clear_cluster(name, 42, nodes: [node()]) ==
               {:ok, %{cleared: [], failed: [node()]}}
    end
  end

  describe "clear_cluster/3 across nodes" do
    @describetag :distributed

    setup do
      unless Node.alive?() do
        {:ok, _pid} = Node.start(:"enc_b8vs_#{System.unique_integer([:positive])}", :shortnames)
      end

      {:ok, peer, peer_node} = :peer.start(%{name: :peer.random_name()})
      :ok = :erpc.call(peer_node, :code, :add_paths, [:code.get_path()])
      {:ok, _apps} = :erpc.call(peer_node, Application, :ensure_all_started, [:telemetry])
      on_exit(fn -> :peer.stop(peer) end)

      %{peer_node: peer_node}
    end

    # Under the peer's kernel_safe_sup, so the cache outlives the :erpc
    # process that asked for it.
    defp start_remote(peer_node, name) do
      opts = [name: name, max_age: 60, max_entries: 2, sweep_interval: :infinity]
      spec = UnwrapCache.child_spec(opts)
      {:ok, _pid} = :erpc.call(peer_node, :supervisor, :start_child, [:kernel_safe_sup, spec])

      :ok
    end

    # sabotage: counted no remote answer as cleared - red.
    test "clears this node and a peer", %{peer_node: peer_node, k1: k1, ref_42: ref_42} do
      {name, _pid} = start_cache()
      :ok = start_remote(peer_node, name)
      :ok = UnwrapCache.put(name, k1, @m1, 0)
      :ok = :erpc.call(peer_node, UnwrapCache, :put, [name, k1, @m1, 0])

      assert UnwrapCache.clear_cluster(name, ref_42, nodes: [node(), peer_node]) ==
               {:ok, %{cleared: [node(), peer_node], failed: []}}

      assert UnwrapCache.fetch(name, k1, 0) == :miss
      assert :erpc.call(peer_node, UnwrapCache, :fetch, [name, k1, 0]) == :miss
    end

    # sabotage: counted no remote answer as cleared - red.
    test "a peer with no cache process counts as cleared", %{
      peer_node: peer_node,
      ref_42: ref_42
    } do
      {name, _pid} = start_cache()

      assert UnwrapCache.clear_cluster(name, ref_42, nodes: [node(), peer_node]) ==
               {:ok, %{cleared: [node(), peer_node], failed: []}}
    end
  end

  describe "material never reaches a printable term" do
    # sabotage: sent the material bare in the put message
    # ({:put, key, material, now}) - red, the inspected term carries it.
    test "the put message does not render the material", %{k1: k1} do
      parent = self()
      name = unique_name()

      owner =
        spawn(fn ->
          receive do
            {:"$gen_call", from, message} ->
              send(parent, {:put_message, message})
              GenServer.reply(from, :ok)
          end
        end)

      Process.register(owner, name)
      :ok = UnwrapCache.put(name, k1, @m1, 0)

      assert_received {:put_message, message}
      rendered = inspect(message, limit: :infinity, printable_limit: :infinity)

      for form <- forms(@m1), do: refute(String.contains?(rendered, form))
    end

    # sabotage: removed format_status/1 - red, the status renders the state
    # rather than :redacted.
    test "the owner's status is redacted", %{k1: k1} do
      {name, _pid} = start_cache()
      :ok = UnwrapCache.put(name, k1, @m1, 0)

      rendered = inspect(:sys.get_status(name), limit: :infinity, printable_limit: :infinity)

      for form <- forms(@m1) ++ forms(elem(k1, 4)), do: refute(String.contains?(rendered, form))
      assert String.contains?(rendered, ":redacted")
    end

    # The unknown call carries the material itself, the worst case: a crash
    # whose message, state or stacktrace arguments reach the log.
    # sabotage: removed format_status/1 - red, the crash report prints the
    # last message. Removed the catch-all handle_call/3 - red, the function
    # clause error's stacktrace prints the call's arguments.
    test "an owner crash logs no material", %{k1: k1} do
      name = unique_name()

      {:ok, pid} =
        UnwrapCache.start_link(
          name: name,
          max_age: 60,
          max_entries: 2,
          sweep_interval: :infinity
        )

      Process.unlink(pid)
      :ok = UnwrapCache.put(name, k1, @m1, 0)
      ref = Process.monitor(pid)

      log =
        capture_log(fn ->
          catch_exit(GenServer.call(name, {:unknown, @m1}))
          assert_receive {:DOWN, ^ref, :process, ^pid, _reason}
          Logger.flush()
        end)

      assert log =~ "terminating"
      for form <- forms(@m1), do: refute(String.contains?(log, form))
    end

    # sabotage: dropped Process.flag(:sensitive, true) from init/1 - red, the
    # queued message is visible to process_info.
    test "the owner is a sensitive process, and drops a stray message" do
      {name, pid} = start_cache()
      :sys.suspend(pid)
      send(pid, {:queued, @m1})

      assert Process.info(pid, :messages) == {:messages, []}

      :sys.resume(pid)

      assert UnwrapCache.size(name) == 0
      assert Process.alive?(pid)
    end
  end

  # An exit is the failure under test, so it is turned into a value the
  # assertion can compare rather than left to end the test before it.
  defp no_exit(fun) do
    fun.()
  catch
    :exit, reason -> {:exited, reason}
  end

  defp forms(binary) do
    [
      binary,
      inspect(binary),
      Base.encode16(binary),
      Base.encode16(binary, case: :lower),
      Base.encode64(binary)
    ]
  end
end
