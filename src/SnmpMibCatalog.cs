using System;
using System.IO;
using System.IO.Compression;
using System.Collections;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Threading;

namespace __NAMESPACE__ {
    // Extract names and numeric arcs only. Never evaluate ASN.1 or follow imports as paths.
    public sealed class MibCatalog {
        private static Regex Pattern(string pattern) {
            return new Regex(pattern, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(5));
        }

        private static readonly Regex Comments = Pattern(@"""[^""]*""|--[^\r\n]*");
        private static readonly Regex Header = Pattern(@"\b([A-Za-z][A-Za-z0-9-]{0,126})\s+DEFINITIONS\s*::=\s*BEGIN\b");
        private static readonly Regex End = Pattern(@"\bEND\b");
        private static readonly Regex Tokens = Pattern(
            @"\b([A-Za-z][A-Za-z0-9-]{0,126})\s+(?:OBJECT\s+IDENTIFIER|OBJECT-TYPE|MODULE-IDENTITY|OBJECT-IDENTITY|NOTIFICATION-TYPE|OBJECT-GROUP|NOTIFICATION-GROUP|MODULE-COMPLIANCE|AGENT-CAPABILITIES)\b|::=\s*\{([^{}]{1,2048})\}");
        private static readonly Regex Arc = Pattern(@"^[\w-]+\(([0-9]+)\)$");
        private static readonly Regex Indexed = Pattern(@"^(1\.3\.6\.1\.4\.1(?:\.[0-9]{1,10}){1,121})\t([A-Za-z][A-Za-z0-9-]{0,126})$");

        private sealed class Definition {
            public string Name, Parent, Suffix;
        }
        private readonly List<Definition> definitions = new List<Definition>();

        public string Add(string text) {
            string clean = Comments.Replace(text, " ");
            Match header = Header.Match(clean);
            if (!header.Success || !End.IsMatch(clean, header.Index + header.Length))
                throw new InvalidDataException("Expected a text MIB module with DEFINITIONS ::= BEGIN and END.");
            string name = null;
            for (Match m = Tokens.Match(clean); m.Success; m = m.NextMatch()) {
                if (m.Groups[1].Success) {
                    if (m.Groups[1].Value != "SYNTAX") name = m.Groups[1].Value;
                    continue;
                }
                if (name == null) continue;
                string[] parts = m.Groups[2].Value.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 0 || parts.Length > 128) { name = null; continue; }
                string parent = null;
                bool valid = true;
                for (int i = 0; i < parts.Length; i++) {
                    string part = Arc.Replace(parts[i], "$1");
                    uint number;
                    if (UInt32.TryParse(part, out number)) parts[i] = number.ToString();
                    else if (i == 0) parent = part;
                    else { valid = false; break; }
                }
                int start = parent == null ? 0 : 1;
                if (valid && start < parts.Length) {
                    if (definitions.Count >= 1000000) throw new InvalidDataException("Too many MIB assignments.");
                    definitions.Add(new Definition { Name = name, Parent = parent,
                        Suffix = String.Join(".", parts, start, parts.Length - start) });
                }
                name = null;
            }
            return header.Groups[1].Value;
        }

        public void Resolve(Hashtable labels) {
            var symbols = new Dictionary<string,string>(StringComparer.Ordinal);
            foreach (DictionaryEntry item in labels) symbols[(string)item.Value] = (string)item.Key;
            var pending = definitions;
            for (int pass = 0; pass < 128 && pending.Count > 0; pass++) {
                var next = new List<Definition>();
                foreach (var entry in pending) {
                    string oid = entry.Suffix;
                    if (entry.Parent != null) {
                        string prefix;
                        if (!symbols.TryGetValue(entry.Parent, out prefix)) { next.Add(entry); continue; }
                        oid = prefix + "." + oid;
                    }
                    if (oid.Length > 1407) continue;
                    symbols[entry.Name] = oid;
                    labels[oid] = entry.Name;
                }
                if (pending.Count == next.Count) break;
                pending = next;
            }
        }

        // Keep vendor names scoped by directory. Identically named symbols from
        // unrelated manufacturers must not become one another's parents.
        public static int BuildArchive(string input, string output, Hashtable seeds, CancellationToken stop) {
            var vendors = new SortedDictionary<string,List<ZipArchiveEntry>>(StringComparer.Ordinal);
            long total = 0;
            int count = 0;
            using (var source = ZipFile.OpenRead(input))
            using (var target = ZipFile.Open(output, ZipArchiveMode.Create)) {
                foreach (var entry in source.Entries) {
                    var path = entry.FullName.Split('/');
                    if (path.Length < 4 || path[1] != "mibs" || entry.Length == 0) continue;
                    if (entry.Length > 64L << 20 || (total += entry.Length) > 768L << 20 || ++count > 15000)
                        throw new InvalidDataException("Vendor MIB archive exceeds size limits.");
                    if (!vendors.ContainsKey(path[2])) vendors[path[2]] = new List<ZipArchiveEntry>();
                    vendors[path[2]].Add(entry);
                }
                int saved = 0;
                var index = new Dictionary<string,string>(StringComparer.Ordinal);
                foreach (var vendor in vendors.Values) {
                    var catalog = new MibCatalog();
                    foreach (var entry in vendor) {
                        stop.ThrowIfCancellationRequested();
                        // Generate all destination names locally. No extraction to disk.
                        byte[] bytes = new byte[entry.Length];
                        using (var stream = entry.Open()) {
                            int read = 0;
                            while (read < bytes.Length) {
                                int n = stream.Read(bytes, read, bytes.Length - read);
                                if (n == 0) throw new InvalidDataException("Incomplete MIB file.");
                                read += n;
                            }
                        }
                        try { catalog.Add(System.Text.Encoding.UTF8.GetString(bytes)); }
                        catch (InvalidDataException) { continue; }
                        catch (RegexMatchTimeoutException) { continue; }
                        using (var file = target.CreateEntry("mibs/" + (++saved) + ".mib", CompressionLevel.Fastest).Open())
                            file.Write(bytes, 0, bytes.Length);
                    }
                    var labels = (Hashtable)seeds.Clone();
                    catalog.Resolve(labels);
                    foreach (DictionaryEntry item in labels) {
                        string oid = (string)item.Key;
                        if (oid.StartsWith("1.3.6.1.4.1.", StringComparison.Ordinal) && !seeds.ContainsKey(oid))
                            index[oid] = (string)item.Value;
                    }
                }
                if (index.Count == 0) throw new InvalidDataException("No vendor OIDs found in the LibreNMS download.");
                using (var writer = new StreamWriter(target.CreateEntry("labels.tsv").Open())) {
                    foreach (var pair in index) writer.WriteLine(pair.Key + "\t" + pair.Value);
                }
                return saved;
            }
        }

        public static void LoadArchive(string path, Hashtable labels) {
            using (var zip = ZipFile.OpenRead(path)) {
                var entry = zip.GetEntry("labels.tsv");
                if (entry == null || entry.Length > 128L << 20) throw new InvalidDataException("Invalid vendor MIB index.");
                using (var reader = new StreamReader(entry.Open())) {
                    string line;
                    while ((line = reader.ReadLine()) != null) {
                        var match = Indexed.Match(line);
                        if (match.Success && !labels.ContainsKey(match.Groups[1].Value))
                            labels[match.Groups[1].Value] = match.Groups[2].Value;
                    }
                }
            }
        }
    }
}
