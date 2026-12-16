using System.Text.Json;

namespace PortWarden.Storage;

public sealed record Activity(DateTimeOffset Time, string Action, string Target, bool Succeeded, string? Detail);

/// <summary>An append-only record of every change made through the app, one JSON object per line.</summary>
public sealed class ActivityLog(AppFiles files, ILogger<ActivityLog> logger)
{
    private readonly string _path = Path.Combine(files.Directory, "activity.jsonl");
    private readonly Lock _lock = new();

    public void Add(string action, string target, bool succeeded, string? detail = null)
    {
        var line = JsonSerializer.Serialize(new Activity(DateTimeOffset.Now, action, target, succeeded, detail), AppFiles.Json);
        lock (_lock)
        {
            try
            {
                using var writer = new StreamWriter(_path, AppFiles.PrivateFile(FileMode.Append));
                writer.Write(line + "\n");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // The change itself already happened; failing the request now would be misleading.
                logger.LogError(e, "Couldn't write to the activity log: {Line}", line);
            }
        }
    }

    public Task RecordAsync(string action, string target, Func<Task> change) =>
        RecordAsync(action, target, async () => { await change(); return true; });

    /// <summary>Runs a change and records whether it worked.</summary>
    public async Task<T> RecordAsync<T>(string action, string target, Func<Task<T>> change)
    {
        try
        {
            var result = await change();
            Add(action, target, true);
            return result;
        }
        catch (AppException e)
        {
            Add(action, target, false, e.Message);
            throw;
        }
    }

    public IReadOnlyList<Activity> Recent(int count)
    {
        lock (_lock)
        {
            if (!File.Exists(_path)) return [];
            return File.ReadLines(_path).TakeLast(count).Select(TryParse).OfType<Activity>().Reverse().ToList();
        }
    }

    private static Activity? TryParse(string line)
    {
        try { return JsonSerializer.Deserialize<Activity>(line, AppFiles.Json); }
        catch (JsonException) { return null; }
    }
}
