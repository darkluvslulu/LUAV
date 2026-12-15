using System.Globalization;

using LUAV.Domain.Results;

using Microsoft.Data.Sqlite;

namespace LUAV.Storage.Sqlite;

/// <summary>
/// Owns the SQLite database file: opens connections with safe pragmas, checks integrity, applies migrations.
/// Call <see cref="InitializeAsync"/> once before using any store.
/// </summary>
public sealed class LuavDatabase
{
    private readonly string _connectionString;

    /// <summary>Creates a database handle for <paramref name="path"/>.</summary>
    public LuavDatabase(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        FilePath = Path.GetFullPath(path);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = FilePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            Pooling = true,
            ForeignKeys = true,
            DefaultTimeout = 5,
        }.ToString();
    }

    /// <summary>Database file path.</summary>
    public string FilePath { get; }

    /// <summary>Schema version this build understands.</summary>
    public static int CurrentSchemaVersion => Migrations.All.Length;

    /// <summary>Opens a connection with LUAV's pragmas applied.</summary>
    public async Task<SqliteConnection> OpenAsync(CancellationToken ct)
    {
        var c = new SqliteConnection(_connectionString);
        try
        {
            await c.OpenAsync(ct).ConfigureAwait(false);
            await ExecAsync(c, "PRAGMA busy_timeout = 5000; PRAGMA synchronous = FULL;", ct).ConfigureAwait(false);
            return c;
        }
        catch
        {
            await c.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Creates the directory if needed, enables WAL, verifies integrity and migrates to
    /// <see cref="CurrentSchemaVersion"/>. Refuses a database written by a newer build.
    /// </summary>
    public async Task<Result> InitializeAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        try
        {
            await using var c = await OpenAsync(ct).ConfigureAwait(false);
            await ExecAsync(c, "PRAGMA journal_mode = WAL;", ct).ConfigureAwait(false);

            var check = Convert.ToString(await ScalarAsync(c, "PRAGMA quick_check;", ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
            if (!string.Equals(check, "ok", StringComparison.Ordinal))
            {
                return new Error("storage.integrity", $"Database integrity check failed: {check}");
            }

            var version = Convert.ToInt32(await ScalarAsync(c, "PRAGMA user_version;", ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
            if (version > CurrentSchemaVersion)
            {
                return new Error("storage.schema.newer", $"Database schema v{version} is newer than this build (v{CurrentSchemaVersion}).");
            }

            for (var v = version; v < CurrentSchemaVersion; v++)
            {
                await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct).ConfigureAwait(false);
                await ExecAsync(c, Migrations.All[v], ct, tx).ConfigureAwait(false);
                await ExecAsync(c, $"PRAGMA user_version = {v + 1};", ct, tx).ConfigureAwait(false);
                await tx.CommitAsync(ct).ConfigureAwait(false);
            }

            return Result.Success();
        }
        catch (SqliteException ex)
        {
            return new Error("storage.open", $"SQLite error {ex.SqliteErrorCode}: {ex.Message}");
        }
    }

    /// <summary>Reads the schema version.</summary>
    public async Task<int> GetSchemaVersionAsync(CancellationToken ct)
    {
        await using var c = await OpenAsync(ct).ConfigureAwait(false);
        return Convert.ToInt32(await ScalarAsync(c, "PRAGMA user_version;", ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
    }

    internal static async Task ExecAsync(SqliteConnection c, string sql, CancellationToken ct, SqliteTransaction? tx = null)
    {
        await using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
#pragma warning disable CA2100 // SQL comes only from compile-time constants (pragmas, migrations), never user input.
        cmd.CommandText = sql;
#pragma warning restore CA2100
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task<object?> ScalarAsync(SqliteConnection c, string sql, CancellationToken ct)
    {
        await using var cmd = c.CreateCommand();
#pragma warning disable CA2100 // Constant SQL.
        cmd.CommandText = sql;
#pragma warning restore CA2100
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
    }
}