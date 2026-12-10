defmodule Encryptor.Provider.GcpKms.UnwrapCache do
  @moduledoc """
  A bounded, per-node cache of unwrapped scope keys for
  `Encryptor.Provider.GcpKms`.

  ADR-0012. Off unless a host asks for it: the provider consults this cache
  only when its options carry `unwrap_cache: [name: name]`, and with that
  option absent nothing here runs. With it set, a second resolution of one
  scope key version inside `max_age` makes no Cloud KMS `Decrypt`.

  ## Starting it

  The host starts the cache in its own supervision tree, under a name it
  chooses, ahead of the vault that resolves through the provider (ADR-0012
  decision 6). It is the one provider process that does not come from
  `c:Encryptor.Provider.child_spec/1`: a store that delegates to the GCP KMS
  provider is the vault's provider, so nothing would ever start this one for
  it.

      children = [
        {Encryptor.Provider.GcpKms.UnwrapCache,
         name: MyApp.UnwrapCache, max_age: 60, max_entries: 4_096},
        MyApp.ScopedVault
      ]

  and the provider's options gain one line:

      unwrap_cache: [name: MyApp.UnwrapCache]

  The numbers above are an example's, not the library's.

    * `:name` - required, an atom. The provider and the clear address the
      cache by it.
    * `:max_age` - required, a positive integer, in seconds. An entry is
      served while `0 <= now - unwrapped_at < max_age * 1000`, in
      milliseconds; at `max_age` it is never served, and a hit does not
      extend it. An age below zero, a clock that ran backwards, is a miss.
    * `:max_entries` - required, a positive integer. The cache never holds
      more. At the bound, entries outside their age window go first; if none
      is, the entry with the oldest unwrap time goes.
    * `:clock` - a zero-arity function returning integer milliseconds,
      defaulting to `System.monotonic_time(:millisecond)`. The owner reads it
      only for its timer sweeps; the provider reads its own `clock:`, so a
      host that injects one injects both.
    * `:sweep_interval` - milliseconds between sweeps, or `:infinity`.
      Defaults to `5_000`.

  Neither bound has a default, and a missing one refuses the start with
  `{:error, {:missing_config, [:unwrap_cache, :max_age]}}` or
  `{:error, {:missing_config, [:unwrap_cache, :max_entries]}}`. A value of
  the wrong kind refuses with `{:error, {:invalid_config, :unwrap_cache, key}}`.

  ## Residency, in plain words

  An entry is deleted, not overwritten. The BEAM cannot overwrite a binary in
  place, so removing a key here means deleting its entry: the bytes stay in
  memory until the runtime reuses it. An entry is deleted on a lookup that
  finds it expired, on a sweep, on a clear, at eviction, and with its table
  when this process stops. An unwrapped scope key is therefore resident for
  up to `max_age` plus the sweep interval per node, where without the cache
  it lives for one call. Plaintext scope keys can appear in a crash dump, if
  the node writes one.

  **A host that starts this cache keeps crash dumps off, or keeps them off
  retained storage.** The owner process is marked sensitive, its table is
  `:private` to it, its status and last message are redacted from what a
  crash report prints, and a key reaches it inside a closure that `inspect/2`
  renders opaquely. None of that removes the obligation (ADR-0012 decision
  5).

  ## When the process is not running

  `fetch/3` answers `:bypass` when it cannot reach the named process, and the
  provider then calls `Decrypt` as it does without the option and stores
  nothing. A missing cache costs calls and can never serve a stale key; the
  `[:encryptor, :unwrap_cache, :bypassed]` event is its only signal
  (ADR-0012 decision 7). `put/4`, `sweep/2`, `clear/2` and `size/1` answer
  as an empty cache would.

  ## The clear

  `clear/2` deletes one scope's entries, every version, or all entries, on
  this node. `clear_cluster/3` does the same on this node and on every other
  listed node, and names the nodes it did not reach; an unreached node still
  drops the entry at `max_age`.

  This package does not gate either function: there is no token, no check
  and no caller rule. Both are callable by any code on a connected node, as
  any exported function is, and the host owns who may trigger them (ADR-0012
  Amendment A, ruled by the operator, 2026-12-10). The answer is a count and
  a node list only, never key material. A count says whether the scope had
  entries on that node, so a host does not hand it to a caller it would not
  let read that fact. A wrongful clear costs at most one extra `Decrypt` per
  scope key version per node.

  ## Telemetry

  The owner emits `[:encryptor, :unwrap_cache, :evicted]` when a store at
  the bound or a sweep deletes entries, and `[:encryptor, :unwrap_cache,
  :cleared]` when a clear deletes any. The provider emits `:hit`, `:missed`
  and `:bypassed`. Each carries the cache's name as `cache` and nothing that
  names a scope, a key or a row (ADR-0012 decision 9; `Encryptor.Telemetry`).
  """

  use GenServer

  alias Encryptor.Telemetry

  @default_sweep_interval 5_000
  @default_cluster_timeout 5_000

  @typedoc "The name the host started the cache under."
  @type name :: atom()

  @typedoc "A scope reference, `Encryptor.Envelope.scope_ref/2`."
  @type scope_ref :: String.t()

  @typedoc """
  The cache key (ADR-0012 decision 2): the row's scope reference, version and
  namespace, the full `CryptoKey` resource name, and the SHA-256 of the row's
  wrapped bytes.
  """
  @type key ::
          {scope_ref(), version :: pos_integer(), namespace :: String.t(),
           crypto_key_name :: String.t(), wrapped_digest :: <<_::256>>}

  @typedoc "What a clear deletes: one scope's entries, or every entry."
  @type target :: scope_ref() | :all

  @type option ::
          {:name, name()}
          | {:max_age, pos_integer()}
          | {:max_entries, pos_integer()}
          | {:clock, (-> integer())}
          | {:sweep_interval, pos_integer() | :infinity}

  @doc false
  def child_spec(opts) when is_list(opts) do
    %{id: Keyword.get(opts, :name, __MODULE__), start: {__MODULE__, :start_link, [opts]}}
  end

  @doc """
  Starts the cache under `:name`, after checking every option.

  A refused option starts no process.
  """
  @spec start_link([option()]) :: GenServer.on_start()
  def start_link(opts) when is_list(opts) do
    with {:ok, config} <- configure(opts) do
      GenServer.start_link(__MODULE__, config, name: config.name)
    end
  end

  @doc """
  The material stored under `key`, if it is fresh at `now` (milliseconds).

  Answers `:miss` for an absent or expired entry, deleting an expired one,
  and `:bypass` when the named process cannot be reached.
  """
  @spec fetch(name(), key(), now :: integer()) :: {:ok, binary()} | :miss | :bypass
  def fetch(name, key, now) when is_atom(name) and is_integer(now) do
    GenServer.call(name, {:fetch, key, now})
  catch
    :exit, _unreachable -> :bypass
  end

  @doc """
  Stores `material` under `key`, unwrapped at `now` (milliseconds).

  The material travels to the owner inside a closure, so the message term
  never renders it. With no process under `name` nothing is stored.
  """
  @spec put(name(), key(), material :: binary(), now :: integer()) :: :ok
  def put(name, key, material, now)
      when is_atom(name) and is_binary(material) and is_integer(now) do
    GenServer.call(name, {:put, key, fn -> material end, now})
  catch
    :exit, _unreachable -> :ok
  end

  @doc """
  Deletes every entry outside its age window at `now`, answering how many.
  """
  @spec sweep(name(), now :: integer()) :: {:ok, non_neg_integer()}
  def sweep(name, now) when is_atom(name) and is_integer(now) do
    GenServer.call(name, {:sweep, now})
  catch
    :exit, _unreachable -> {:ok, 0}
  end

  @doc """
  Deletes the target's entries on this node: every version of one scope
  reference, or `:all`.

  Not gated by this package; see "The clear" above. Any other target is
  refused and nothing is cleared. With no process under `name` it answers
  `{:ok, 0}`.
  """
  @spec clear(name(), target()) ::
          {:ok, non_neg_integer()} | {:error, {:invalid_config, :unwrap_cache, :target}}
  def clear(name, target) when is_atom(name) and (is_binary(target) or target == :all) do
    GenServer.call(name, {:clear, target})
  catch
    :exit, _unreachable -> {:ok, 0}
  end

  def clear(_name, _target), do: {:error, {:invalid_config, :unwrap_cache, :target}}

  @doc """
  Clears the target on this node and on every other listed node.

  `:nodes` defaults to `[node() | Node.list()]` and `:timeout` to `5_000`
  milliseconds. This node is cleared by a direct `clear/2`, even when every
  remote fails; the others by one `:erpc.multicall/5` of `clear/2`. A node
  whose clear answered `{:ok, count}` is listed under `cleared`, a node with
  no cache process among them; a node that raised, lacks this module, did
  not answer in time, or refused the target is listed under `failed`.

  Not gated by this package; see "The clear" above.
  """
  @spec clear_cluster(name(), target(), [{:nodes, [node()]} | {:timeout, timeout()}]) ::
          {:ok, %{cleared: [node()], failed: [node()]}}
  def clear_cluster(name, target, opts \\ []) when is_atom(name) and is_list(opts) do
    nodes = opts |> Keyword.get(:nodes, [node() | Node.list()]) |> Enum.uniq()
    timeout = Keyword.get(opts, :timeout, @default_cluster_timeout)
    remotes = List.delete(nodes, node())

    local =
      if node() in nodes,
        do: %{node() => cleared?(clear(name, target))},
        else: %{}

    answers =
      remotes
      |> :erpc.multicall(__MODULE__, :clear, [name, target], timeout)
      |> Enum.map(&remote_cleared?/1)

    reached = Map.merge(local, Map.new(Enum.zip(remotes, answers)))
    {cleared, failed} = Enum.split_with(nodes, &Map.fetch!(reached, &1))

    {:ok, %{cleared: cleared, failed: failed}}
  end

  @doc """
  How many entries the cache holds now. `0` with no process under `name`.
  """
  @spec size(name()) :: non_neg_integer()
  def size(name) when is_atom(name) do
    GenServer.call(name, :size)
  catch
    :exit, _unreachable -> 0
  end

  @spec cleared?({:ok, non_neg_integer()} | {:error, term()}) :: boolean()
  defp cleared?({:ok, count}) when is_integer(count), do: true
  defp cleared?(_refused), do: false

  @spec remote_cleared?({:ok, term()} | {atom(), term()}) :: boolean()
  defp remote_cleared?({:ok, answer}), do: cleared?(answer)
  defp remote_cleared?(_failed), do: false

  # Server

  @impl GenServer
  def init(config) do
    Process.flag(:sensitive, true)
    table = :ets.new(__MODULE__, [:set, :private])
    schedule(config.sweep_interval)

    {:ok, Map.put(config, :table, table)}
  end

  @impl GenServer
  def handle_call({:fetch, key, now}, _from, state) do
    case :ets.lookup(state.table, key) do
      [{^key, material, unwrapped_at}] ->
        if fresh?(state, unwrapped_at, now) do
          {:reply, {:ok, material}, state}
        else
          :ets.delete(state.table, key)
          {:reply, :miss, state}
        end

      [] ->
        {:reply, :miss, state}
    end
  end

  def handle_call({:put, key, material, now}, _from, state) when is_function(material, 0) do
    unless :ets.member(state.table, key), do: make_room(state, now)
    :ets.insert(state.table, {key, material.(), now})

    {:reply, :ok, state}
  end

  def handle_call({:sweep, now}, _from, state), do: {:reply, {:ok, expire(state, now)}, state}

  def handle_call({:clear, target}, _from, state) do
    count = delete_target(state.table, target)
    if count > 0, do: Telemetry.unwrap_cache_cleared(state.name, count, target_kind(target))

    {:reply, {:ok, count}, state}
  end

  def handle_call(:size, _from, state), do: {:reply, :ets.info(state.table, :size), state}

  # An unknown call stops the owner without a stacktrace: a function clause
  # error's stacktrace would carry the call's arguments into the crash
  # report, outside what format_status/1 redacts.
  def handle_call(_unknown, _from, state), do: {:stop, :unexpected_call, state}

  @impl GenServer
  def handle_info(:sweep, state) do
    expire(state, state.clock.())
    schedule(state.sweep_interval)

    {:noreply, state}
  end

  # Anything else is dropped unread: a stray message is not worth a crash
  # report that would print it.
  def handle_info(_stray, state), do: {:noreply, state}

  # What a crash report or `:sys.get_status/1` prints: neither the last
  # message, which may be a store's closure, nor the state, which names the
  # table the keys are in.
  @impl GenServer
  def format_status(status) do
    status
    |> redact(:message)
    |> redact(:state)
  end

  defp redact(status, field) do
    if Map.has_key?(status, field), do: Map.put(status, field, :redacted), else: status
  end

  # ADR-0012 decision 3: served while 0 <= age < max_age, in milliseconds.
  defp fresh?(state, unwrapped_at, now) do
    age = now - unwrapped_at
    age >= 0 and age < state.max_age_ms
  end

  # ADR-0012 decision 4: entries outside their age window first; if that
  # frees nothing, the entry with the oldest unwrap time.
  defp make_room(state, now) do
    if :ets.info(state.table, :size) >= state.max_entries and expire(state, now) == 0 do
      evict_oldest(state)
    end
  end

  defp expire(state, now) do
    stale =
      :ets.foldl(
        fn {key, _material, unwrapped_at}, acc ->
          if fresh?(state, unwrapped_at, now), do: acc, else: [key | acc]
        end,
        [],
        state.table
      )

    Enum.each(stale, &:ets.delete(state.table, &1))
    count = length(stale)
    if count > 0, do: Telemetry.unwrap_cache_evicted(state.name, count, :expired)

    count
  end

  defp evict_oldest(state) do
    {key, _unwrapped_at} =
      :ets.foldl(
        fn
          {key, _material, at}, {_oldest, oldest_at} when at < oldest_at -> {key, at}
          {key, _material, at}, nil -> {key, at}
          _entry, oldest -> oldest
        end,
        nil,
        state.table
      )

    :ets.delete(state.table, key)
    Telemetry.unwrap_cache_evicted(state.name, 1, :capacity)
  end

  defp delete_target(table, :all) do
    count = :ets.info(table, :size)
    :ets.delete_all_objects(table)

    count
  end

  defp delete_target(table, scope_ref) do
    :ets.select_delete(table, [{{{scope_ref, :_, :_, :_, :_}, :_, :_}, [], [true]}])
  end

  defp target_kind(:all), do: :all
  defp target_kind(_scope_ref), do: :scope

  defp schedule(:infinity), do: :ok
  defp schedule(interval), do: Process.send_after(self(), :sweep, interval)

  # Configuration

  @spec configure(keyword()) :: {:ok, map()} | {:error, Encryptor.Error.reason()}
  defp configure(opts) do
    with {:ok, name} <- fetch_option(opts, :name, &is_atom/1),
         {:ok, max_age} <- fetch_option(opts, :max_age, &positive?/1),
         {:ok, max_entries} <- fetch_option(opts, :max_entries, &positive?/1),
         {:ok, clock} <- optional(opts, :clock, &default_clock/0, &is_function(&1, 0)),
         {:ok, interval} <-
           optional(opts, :sweep_interval, @default_sweep_interval, &interval?/1) do
      {:ok,
       %{
         name: name,
         max_age_ms: max_age * 1_000,
         max_entries: max_entries,
         clock: clock,
         sweep_interval: interval
       }}
    end
  end

  defp fetch_option(opts, key, valid?) do
    case Keyword.fetch(opts, key) do
      {:ok, value} -> check(key, value, valid?)
      :error -> {:error, {:missing_config, [:unwrap_cache, key]}}
    end
  end

  defp optional(opts, key, default, valid?) do
    case Keyword.fetch(opts, key) do
      {:ok, value} -> check(key, value, valid?)
      :error -> {:ok, default}
    end
  end

  defp check(key, value, valid?) do
    if valid?.(value) and value != nil,
      do: {:ok, value},
      else: {:error, {:invalid_config, :unwrap_cache, key}}
  end

  defp positive?(value), do: is_integer(value) and value > 0
  defp interval?(value), do: value == :infinity or positive?(value)

  defp default_clock, do: System.monotonic_time(:millisecond)
end
