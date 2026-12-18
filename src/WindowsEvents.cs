using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Xml.Linq;

namespace Sillguard;

public record WindowsBlock(long RecordId, DateTimeOffset TimeUtc, int EventId, string Component, string Image,
    string ProcessId, string Operation, string Target, string Attribution, string? FilterId = null, Rule? Candidate = null);
public record BlockReport(string PolicyId, int Revision, int Minutes, int Examined, bool Truncated, WindowsBlock[] Blocks,
    string Notice = "Windows recorded these failures. Directory matches do not prove the caller SID or which policy caused the failure.");

public static class WindowsEvents
{
    const int Limit = 10000;
    const string Provider = "Microsoft-Windows-Security-Auditing";
    public static BlockReport Read(Policy p, int minutes)
    {
        if (minutes is < 1 or > 10080) throw new InvalidDataException("Use 1 to 10080 minutes.");
        string filter = $"*[System[Provider[@Name='{Provider}'] and (EventID=5157 or EventID=5152 or EventID=5155 or EventID=5031 or EventID=4656) and TimeCreated[timediff(@SystemTime) <= {minutes * 60000L}]]]";
        var query = new EventLogQuery("Security", PathType.LogName, filter) { ReverseDirection = true };
        int scanned = 0;
        List<WindowsBlock> rows = [];
        try
        {
            using var reader = new EventLogReader(query);
            while (scanned < Limit && rows.Count < 500)
            {
                using var evt = reader.ReadEvent();
                if (evt == null) break;
                scanned++;
                var row = Parse(p, evt.ToXml());
                if (row != null) rows.Add(row);
            }
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            throw new InvalidOperationException("Security log unavailable. Use an authorized Event Log reader account. Sillguard does not change audit settings.", ex);
        }
        return new(p.Id, p.Revision, minutes, scanned, rows.Count == 500 || scanned == Limit, rows.ToArray());
    }

    public static void Watch(Policy p, int seconds)
    {
        if (seconds is < 1 or > 86400) throw new InvalidDataException("Use 1 to 86400 seconds.");
        var start = DateTimeOffset.UtcNow;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        long last = 0;
        var compact = new System.Text.Json.JsonSerializerOptions(Codec.Json) { WriteIndented = false };
        do
        {
            var batch = Read(p, 1);
            if (batch.Truncated) Console.Error.WriteLine("Busy Security log. Events may be missing.");
            foreach (var row in batch.Blocks.Reverse().Where(x => x.TimeUtc >= start && x.RecordId > last))
            {
                Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(row, compact));
                last = row.RecordId;
            }
            var remaining = seconds * 1000 - clock.ElapsedMilliseconds;
            if (remaining <= 0) break;
            Thread.Sleep((int)Math.Min(3000, remaining));
        } while (true);
    }

    internal static string DrivePath(string image)
    {
        if (image.StartsWith(@"\??\")) return image[4..];
        if (!image.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return image;
        foreach (var disk in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed))
        {
            var buffer = new StringBuilder(4096);
            if (QueryDosDeviceW(disk.Name[..2], buffer, buffer.Capacity) == 0) continue;
            var device = buffer.ToString();
            if (Paths.Below(image, device)) return disk.Name[..2] + image[device.Length..];
        }
        return image;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern uint QueryDosDeviceW(string drive, StringBuilder device, int size);

    internal static WindowsBlock? Parse(Policy p, string xml)
    {
        var root = XElement.Parse(xml);
        var ns = root.Name.Namespace;
        var sys = root.Element(ns + "System");
        if (sys == null || (string?)sys.Element(ns + "Provider")?.Attribute("Name") != Provider) return null;
        int eventId = (int?)sys.Element(ns + "EventID") ?? 0;
        if (eventId is not (5152 or 5157 or 5155 or 5031 or 4656)) return null;
        if (eventId == 4656)
        {
            var flags = sys.Element(ns + "Keywords")?.Value.Replace("0x", "", StringComparison.OrdinalIgnoreCase);
            if (!ulong.TryParse(flags, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var bits) || (bits & 0x0010000000000000UL) == 0) return null;
        }
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in root.Element(ns + "EventData")?.Elements(ns + "Data") ?? [])
            fields[(string?)item.Attribute("Name") ?? ""] = item.Value;
        string Field(string key) => fields.GetValueOrDefault(key, "");
        string image = DrivePath(Field(eventId == 4656 ? "ProcessName" : "Application"));
        var role = Paths.Match(p, image);
        if (role == null) return null;
        var exact = role.Executables.Prepend(role.Image).Contains(image, StringComparer.OrdinalIgnoreCase);
        var source = exact ? "Registered path" : "Directory match";
        var time = DateTimeOffset.Parse((string?)sys.Element(ns + "TimeCreated")?.Attribute("SystemTime") ?? "", CultureInfo.InvariantCulture);
        Rule? candidate = null;
        string operation, target;
        if (eventId == 4656)
        {
            operation = $"{Field("ObjectType")} handle denied · {Field("AccessMask")}";
            target = Field("ObjectName");
        }
        else if (eventId is 5031 or 5155)
        {
            operation = "Inbound listener blocked";
            target = eventId == 5031 ? Field("Profiles") : $"{Field("SourceAddress")} · {Field("SourcePort")}";
        }
        else
        {
            var direction = Field("Direction") switch { "%%14592" => "inbound", "%%14593" => "outbound", _ => "unknown" };
            var protocol = Field("Protocol") switch { "6" => "tcp", "17" => "udp", var x => x };
            var ip = Field(direction == "inbound" ? "SourceAddress" : "DestAddress");
            var port = Field("DestPort");
            operation = $"{protocol.ToUpperInvariant()} {direction} blocked";
            target = direction == "unknown" ? $"{Field("SourceAddress")} → {Field("DestAddress")}" : $"{ip} · {port}";
            if (int.TryParse(port, out var n))
            {
                var proposed = new Rule("network", direction, ip, protocol, n);
                try { Compiler.ValidateRule(proposed); candidate = proposed; } catch (InvalidDataException) { }
            }
        }
        return new((long?)sys.Element(ns + "EventRecordID") ?? 0, time, eventId, role.Id, image, Field("ProcessId"),
            operation, target, source, fields.GetValueOrDefault("FilterRTID"), candidate);
    }
}
