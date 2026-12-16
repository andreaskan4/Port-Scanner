using System.Text.Json;
using System.Text.Json.Serialization;

namespace PortWarden.Storage;

/// <summary>Where the app keeps its files: ~/.config/portwarden on Linux, ~/Library/Application Support/portwarden on macOS
/// and %AppData%\\portwarden on Windows. Only you can read them; on Windows that folder is already private.</summary>
public sealed class AppFiles
{
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    public AppFiles(string? directory = null)
    {
        Directory = directory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData, Environment.SpecialFolderOption.Create), "portwarden");
        if (OperatingSystem.IsWindows()) System.IO.Directory.CreateDirectory(Directory);
        else System.IO.Directory.CreateDirectory(Directory, OwnerOnly | UnixFileMode.UserExecute);
    }

    public string Directory { get; }

    public T? Read<T>(string name) where T : class
    {
        var path = Path.Combine(Directory, name);
        if (!File.Exists(path)) return null;
        try
        {
            return JsonSerializer.Deserialize<T>(File.ReadAllText(path), Json);
        }
        catch (JsonException e)
        {
            throw new InvalidOperationException($"{path} is damaged ({e.Message}). Fix or delete it, then start the app again.", e);
        }
    }

    public void Write<T>(string name, T value) => WriteText(name, JsonSerializer.Serialize(value, Json));

    public string WriteText(string name, string text)
    {
        // Write next to the real file and swap, so a crash can't leave half a file behind.
        // The file is created private, so there's no moment when others can read it.
        var path = Path.Combine(Directory, name);
        var temporary = path + ".tmp";
        File.Delete(temporary);
        using (var writer = new StreamWriter(temporary, PrivateFile(FileMode.CreateNew))) writer.Write(text);
        File.Move(temporary, path, overwrite: true);
        return path;
    }

    public static FileStreamOptions PrivateFile(FileMode mode)
    {
        var options = new FileStreamOptions { Mode = mode, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = OwnerOnly;
        return options;
    }
}
