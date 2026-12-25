using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;

namespace NetworkTools.Traces
{
    public static class TraceGraph
    {
        const string Ink = "#172536", Sub = "#55677a", Accent = "#1456ba", Label = "#42556a";
        const string NoReply = "No reply";
        const int Clear = 86, Gutter = 56, Step = Clear * 2 + Gutter, Start = Clear + 8, Header = 20;
        static readonly XNamespace Svg = "http://www.w3.org/2000/svg";
        static readonly string[] Colors = { Accent, "#067251", "#954700", "#7a35b5" };
        static readonly string[] Glyphs = { "●", "■", "◆", "▲" };

        sealed class HopRow
        {
            public HopRow() {}
            public int Hop { get; set; }
            public string Protocol { get; set; }
            public string Destination { get; set; }
            public bool DestinationReached { get; set; }
            public long DestinationReplies { get; set; }
            public long Sent { get; set; }
            public long Received { get; set; }
            public double? MinMs { get; set; }
            public double? AvgMs { get; set; }
            public double? MaxMs { get; set; }
            public Responder[] Responders { get; set; }
            public JsonElement SourceId { get; set; }
            public string Source { get; set; }
            public string SourceAddress { get; set; }
            public string SourceState { get; set; }
            public bool? SourceDirect { get; set; }
            public bool IsLocal { get; set; }
            public string Kind => string.IsNullOrEmpty(Protocol) ? "ICMP" : Protocol;
            public double?[] Latency => new[] { MinMs, AvgMs, MaxMs };
            public bool Comparison => SourceId.ValueKind != JsonValueKind.Undefined || Source != null;
        }

        sealed class Responder
        {
            public Responder() {}
            public string Address { get; set; }
            public string HostName { get; set; }
            public long Received { get; set; }
            public double? MinMs { get; set; }
            public double? AvgMs { get; set; }
            public double? MaxMs { get; set; }
            public double?[] Latency => new[] { MinMs, AvgMs, MaxMs };
        }

        sealed class Node
        {
            public int Hop;
            public string Address, HostName;
            public bool Missing, Reached;
            public long Count, Sent;
            public double?[] Latency;
        }

        sealed class SourcePath
        {
            public string Name, Address, State, Color, Glyph;
            public bool Direct, Local;
            public int Shape;
            public double Y;
            public List<Node[]> Columns;
        }

        sealed class Point
        {
            public double X, Y;
            public int Hop;
            public bool Fork, Uncertain, Branches;
        }

        public static string Render(string json, bool rawCounts)
        {
            var rows = JsonSerializer.Deserialize<HopRow[]>(json) ?? Array.Empty<HopRow>();
            var sources = rows.Where(row => row.Comparison).GroupBy(row =>
                (row.SourceId.ValueKind != JsonValueKind.Undefined ? row.SourceId.GetRawText() : null,
                 row.SourceId.ValueKind == JsonValueKind.Undefined && row.IsLocal,
                 row.SourceId.ValueKind == JsonValueKind.Undefined ? row.Source : null,
                 row.SourceId.ValueKind == JsonValueKind.Undefined ? row.SourceAddress : null)).ToArray();
            var export = Element("svg");
            var width = 500.0;
            var height = 0.0;
            int chartIndex = 0;
            foreach (var protocol in rows.GroupBy(row => row.Kind).OrderBy(group =>
                group.Key == "ICMP" ? 0 : group.Key == "UDP" ? 1 : 2))
            {
                var hops = protocol.OrderBy(row => row.Hop).ToArray();
                var title = protocol.Key + " · " + hops[0].Destination;
                var paths = sources.Select((source, index) => PathFor(source, index, protocol.Key)).ToArray();
                var chart = paths.Length > 0 ? ComparisonChart(paths, rawCounts) :
                    SoloChart(hops, protocol.Key == "UDP", rawCounts, "trace-arrow-" + chartIndex);
                chartIndex++;
                width = Math.Max(width, (double)chart.Attribute("width"));
                export.Add(Text(14, height + 21, title, "heading"),
                    Text(14, height + 38, "Latency: minimum / average / maximum in milliseconds", "legend"));
                var local = paths.FirstOrDefault(path => path.Local) ?? paths.FirstOrDefault();
                for (int i = 0; i < paths.Length; i++)
                {
                    var path = paths[i];
                    string name = path.Name + (path.Address.Length == 0 ? "" : " · " + path.Address);
                    var difference = path == local ? null : FirstDifference(local, path);
                    if (difference.HasValue) name += " · first different reply at hop " + Number(difference.Value);
                    width = Math.Max(width, 48 + name.Length * 7.0);
                    var legend = Text(14, height + 54 + i * 16, " " + name, "legend");
                    legend.AddFirst(Element("tspan", "fill", path.Color, "text", path.Glyph));
                    export.Add(legend);
                }
                height += 50 + paths.Length * 16;
                chart.SetAttributeValue("y", height);
                export.Add(chart);
                height += (double)chart.Attribute("height");
            }
            height = Math.Max(1, height);
            Size(export, width, height);
            export.AddFirst(Element("rect", "width", width, "height", height, "fill", "white"));
            return export.ToString(SaveOptions.DisableFormatting);
        }

        static SourcePath PathFor(IEnumerable<HopRow> group, int index, string protocol)
        {
            var source = group.First();
            var columns = group.Where(row => row.Kind == protocol).OrderBy(row => row.Hop).Select(ComparisonNodes).ToList();
            if (protocol == "UDP")
            {
                int end = columns.FindLastIndex(column => column.Any(node => !node.Missing)) + 1;
                columns.RemoveRange(end, columns.Count - end);
            }
            return new SourcePath
            {
                Name = source.Source ?? (source.IsLocal ? "Local" : source.SourceAddress ?? "Peer"),
                Address = source.SourceAddress ?? "",
                State = source.SourceState ?? (columns.Count > 0 ? "Completed" : "Waiting"),
                Direct = source.SourceDirect ?? true,
                Local = source.IsLocal,
                Glyph = Glyphs[index % 4],
                Color = Colors[(index + index / 4) % 4],
                Shape = index % 4,
                Columns = columns
            };
        }

        static Node[] ComparisonNodes(HopRow row)
        {
            var nodes = new List<Node>();
            foreach (var responder in (row.Responders ?? Array.Empty<Responder>())
                .OrderBy(item => item.Address, Comparer<string>.Create(CompareAddress)))
            {
                long reached = responder.Address == row.Destination ? row.DestinationReplies : 0;
                long intermediate = responder.Received - reached;
                if (intermediate > 0) nodes.Add(Reply(intermediate, false));
                if (reached > 0) nodes.Add(Reply(reached, true));

                Node Reply(long count, bool destination)
                {
                    // A single address can both terminate and forward probes at this TTL.
                    // An aggregate for that address cannot describe either subset.
                    var latency = count == responder.Received ? responder.Latency : Array.Empty<double?>();
                    if (count == row.Received && !latency.Any(value => value.HasValue)) latency = row.Latency;
                    return new Node
                    {
                        Hop = row.Hop, Address = responder.Address, HostName = responder.HostName,
                        Count = count, Sent = row.Sent, Reached = destination, Latency = latency
                    };
                }
            }
            if (row.Sent > row.Received || nodes.Count == 0)
                nodes.Add(new Node { Hop = row.Hop, Address = NoReply, Missing = true,
                    Count = row.Sent - row.Received, Sent = row.Sent, Latency = Array.Empty<double?>() });
            return nodes.ToArray();
        }

        // Match the web graph's numeric comparison for IP address components.
        static int CompareAddress(string left, string right)
        {
            int a = 0, b = 0;
            while (a < left.Length && b < right.Length)
            {
                if (char.IsDigit(left[a]) && char.IsDigit(right[b]))
                {
                    int endA = a, endB = b;
                    while (endA < left.Length && char.IsDigit(left[endA])) endA++;
                    while (endB < right.Length && char.IsDigit(right[endB])) endB++;
                    while (a < endA && left[a] == '0') a++;
                    while (b < endB && right[b] == '0') b++;
                    int numeric = (endA - a).CompareTo(endB - b);
                    if (numeric == 0) numeric = string.CompareOrdinal(left, a, right, b, endA - a);
                    if (numeric != 0) return numeric;
                    a = endA;
                    b = endB;
                }
                else
                {
                    int ordinal = char.ToLowerInvariant(left[a++]).CompareTo(char.ToLowerInvariant(right[b++]));
                    if (ordinal != 0) return ordinal;
                }
            }
            return (left.Length - a).CompareTo(right.Length - b);
        }

        static int? FirstDifference(SourcePath local, SourcePath remote)
        {
            var here = Intermediate(local);
            var there = Intermediate(remote);
            var firstShared = there.FirstOrDefault(node => here.Any(other => other.Address == node.Address));
            if (firstShared == null || firstShared.Hop != 1 ||
                here.First(node => node.Address == firstShared.Address).Hop != 1) return null;
            for (int hop = 1; ; hop++)
            {
                var a = here.Where(node => node.Hop == hop).ToArray();
                var b = there.Where(node => node.Hop == hop).ToArray();
                if (a.Length == 0 || b.Length == 0) return null;
                if (!a.Any(node => b.Any(other => other.Address == node.Address))) return hop;
            }
        }

        static Node[] Intermediate(SourcePath path) => path.Columns.SelectMany(column => column)
            .Where(node => !node.Missing && !node.Reached).ToArray();

        static XElement SoloChart(HopRow[] hops, bool udp, bool rawCounts, string markerId)
        {
            if (udp) hops = hops.Take(Array.FindLastIndex(hops, row => row.Received > 0) + 1).ToArray();
            const int firstX = 75, y = 66, branch = 125;
            var splits = hops.Select((hop, index) => hop.DestinationReached &&
                (index < hops.Length - 1 || hop.DestinationReplies < hop.Received)).ToArray();
            var chart = Chart(firstX * 2 + 148 * hops.Length + 32 * splits.Count(split => split),
                149 + (splits.Contains(true) ? branch : 0), "Traceroute in hop order");
            chart.Add(Element("defs", Element("marker", "id", markerId, "markerWidth", 7, "markerHeight", 7,
                "refX", 6, "refY", 3, "orient", "auto", Element("path", "d", "M0 0L6 3L0 6Z", "fill", Accent))),
                SoloStroke(Element("circle", "cx", firstX, "cy", y, "r", 7), "trace-node", false),
                Text(firstX, 97, "Local", "trace-name"));
            int x = firstX, previousHop = 0;
            bool previousGap = false, canContinue = true;
            string arrow = "url(#" + markerId + ")";
            for (int i = 0; i < hops.Length; i++)
            {
                var hop = hops[i];
                int start = x + 10;
                x += splits[i] ? 180 : 148;
                var responders = hop.Responders ?? Array.Empty<Responder>();
                long received = hop.Received;
                if (splits[i])
                {
                    int mid = x - 90;
                    if (canContinue) chart.Add(SoloStroke(Element("path", "marker-end", arrow,
                        "d", Geometry($"M{start} {y} H{mid-12} q12 0 12 12 V{y+branch-12} q0 12 12 12 H{x-12}")),
                        "trace-edge", true));
                    var endpoint = new Responder { Address = hop.Destination, Received = hop.DestinationReplies,
                        HostName = responders.FirstOrDefault(item => item.Address == hop.Destination)?.HostName };
                    chart.Add(SoloNode(hop, x, branch, new[] { endpoint }, endpoint.Received, true, rawCounts));
                    received -= endpoint.Received;
                    responders = responders.Select(item => item.Address != hop.Destination ? item :
                        new Responder { Address = item.Address, HostName = item.HostName,
                            Received = item.Received - endpoint.Received }).Where(item => item.Received > 0).ToArray();
                }
                bool gap = splits[i] || responders.Length != 1;
                if (canContinue) chart.Add(SoloStroke(Element("line", "x1", start, "y1", y, "x2", x-12, "y2", y,
                    "marker-end", arrow), "trace-edge", gap || previousGap || hop.Hop != previousHop + 1));
                chart.Add(SoloNode(hop, x, 0, responders, received, hop.DestinationReached && !splits[i], rawCounts));
                canContinue = !splits[i] || received > 0;
                previousGap = gap;
                previousHop = hop.Hop;
            }
            return chart;
        }

        static XElement SoloNode(HopRow hop, int x, int offset, Responder[] responders, long received,
            bool destination, bool rawCounts)
        {
            string description = string.Join(", ", responders.Select(item => item.Address +
                (string.IsNullOrEmpty(item.HostName) ? "" : " " + item.HostName) + " (" + Number(item.Received) + " replies)"));
            string name = responders.Length == 1 ? responders[0].HostName : null;
            bool named = !string.IsNullOrEmpty(name);
            string address = responders.Length == 1 ? responders[0].Address : responders.Length > 0 ?
                Number(responders.Length) + " responders" : NoReply;
            var group = Element("g", "transform", Geometry($"translate(0 {offset})"),
                Element("title", "text", description.Length > 0 ? description : "No replies at this hop"),
                Text(x, named ? 27 : 43, (destination ? "Destination · " : "Hop ") + Number(hop.Hop), "trace-caption"));
            if (named) group.Add(Text(x, 43, Shorten(name, 20), "trace-caption"));
            group.Add(SoloStroke(Element("circle", "cx", x, "cy", 66, "r", 8), "trace-node", responders.Length == 0),
                Text(x, 97, address.Length > 22 ? address.Substring(0, 19) + "…" : address, "trace-name"),
                Text(x, 116, Share(received > 0 ? received : hop.Sent - hop.Received, hop.Sent, rawCounts) +
                    (received > 0 ? " replies" : " unanswered"), "trace-caption"));
            if (received > 0 && received == hop.Received && hop.AvgMs.HasValue)
                group.Add(Text(x, 134, FormatLatency(hop.Latency), "trace-caption",
                    Element("title", "text", "Minimum / average / maximum latency in milliseconds")));
            return group;
        }

        static XElement ComparisonChart(SourcePath[] paths, bool rawCounts)
        {
            var observed = paths.Where(path => path.Columns.Count > 0).ToArray();
            int last = Math.Max(1, observed.SelectMany(path => path.Columns).Select(column => column[0].Hop).DefaultIfEmpty().Max());
            var first = paths[0].Columns.FirstOrDefault()?.FirstOrDefault();
            bool compare = observed.Length > 1;
            bool commonGateway = compare && first != null && !first.Missing && !first.Reached && first.Hop == 1 &&
                observed.All(path => path.Direct && path.Columns[0].Length == 1 && !path.Columns[0][0].Reached &&
                    path.Columns[0][0].Hop == 1 && path.Columns[0][0].Address == first.Address);
            string destination = observed.FirstOrDefault()?.Columns.Last().FirstOrDefault(node => node.Reached)?.Address;
            bool commonDestination = compare && destination != null && observed.All(path =>
                path.Columns.Last().Any(node => node.Reached && node.Address == destination) &&
                path.Columns.Last().All(node => node.Reached || node.Missing));
            bool IsEnd(SourcePath path, Node[] column) => commonDestination && column == path.Columns.Last();
            var allNodes = observed.SelectMany(path => path.Columns).SelectMany(column => column).ToArray();
            int extra = (paths.Any(path => path.Address.Length > 25) || allNodes.Any(node => node.Address.Length > 25) ? 14 : 0) +
                (allNodes.Any(node => !string.IsNullOrEmpty(node.HostName)) ? 14 : 0);
            int rowHeight = 108 + extra * 2;
            const int lossOffset = 68;
            double height = Header;
            foreach (var path in paths)
            {
                double above = 0, below = 0;
                foreach (var column in path.Columns)
                {
                    bool end = IsEnd(path, column);
                    int replies = end ? 1 : column.Count(node => !node.Missing);
                    double spread = Math.Max(0, replies - 1) * rowHeight / 2.0;
                    above = Math.Max(above, spread);
                    below = Math.Max(below, spread + (!end && replies > 0 && replies < column.Length ?
                        lossOffset + 32 - rowHeight / 2.0 : 0));
                }
                path.Y = height + above + rowHeight / 2.0;
                height = path.Y + below + rowHeight / 2.0;
            }
            int middle = observed.Length / 2;
            double sharedY = compare ? (observed[middle-1].Y + observed[middle].Y) / 2.0 : 0;
            var chart = Chart(Start * 2 + Step * last, height + 24, "Observed paths to the destination");
            var edges = Element("g");
            var nodes = Element("g");
            chart.Add(edges, nodes);
            var endpoints = new HashSet<(int, string)>();
            var headings = new HashSet<int>();
            foreach (var path in paths)
            {
                double y = path.Y;
                double lane = Array.IndexOf(observed, path) - (observed.Length - 1) / 2.0;
                double sharedLane = sharedY + lane * Math.Min(6, 12.0 / Math.Max(1, observed.Length - 1));
                nodes.Add(Dot(Start, y, path.Shape, path.Color), ShortText(Start, y-16, path.Name, "trace-data"),
                    Address(Start, y+23, path.Address, "trace-label", true),
                    ShortText(Start, y+39+(path.Address.Length > 25 ? 14 : 0), path.State, "trace-label"));
                var previous = new Point { X = Start, Y = y };
                foreach (var samples in path.Columns)
                {
                    bool commonEnd = IsEnd(path, samples);
                    var column = commonEnd ? samples.Where(node => node.Reached).ToArray() : samples;
                    int hop = column[0].Hop, x = Start + Step * (commonEnd ? last : hop);
                    if (headings.Add(x)) nodes.Add(ShortText(x, Header, commonEnd ? "Destination" : "Hop " + Number(hop), "trace-label"));
                    bool multi = column.Length > 1;
                    int replies = column.Count(node => !node.Missing);
                    bool uncertain = replies == 0;
                    if (multi && previous != null)
                    {
                        var junction = new Point { X = x - Clear - 22, Y = y, Hop = hop - 1, Fork = true };
                        Connect(edges, previous, junction, path.Color, previous.Uncertain || hop != previous.Hop + 1 ||
                            (previous.Branches && replies > 1));
                        previous = junction;
                    }
                    bool Continues(Node node) => !node.Reached && (!multi || !node.Missing);
                    var merge = samples != path.Columns.Last() && column.Count(Continues) > 1 ?
                        new Point { X = x + Clear + 22, Y = y, Fork = true } : null;
                    Point next = null;
                    for (int i = 0; i < column.Length; i++)
                    {
                        var node = column[i];
                        bool commonFirst = commonGateway && hop == 1;
                        bool loss = node.Missing && replies > 0;
                        double rowY = commonFirst || commonEnd ? sharedLane : loss ? y + (replies - 1) / 2.0 * rowHeight + lossOffset :
                            y + (i - (Math.Max(1, replies) - 1) / 2.0) * rowHeight;
                        var marker = new Point { X = x, Y = rowY };
                        if (previous != null) Connect(edges, previous, marker, path.Color,
                            node.Missing || uncertain || previous.Uncertain || hop != previous.Hop + 1, loss);
                        bool named = !string.IsNullOrEmpty(node.HostName), longAddress = node.Address.Length > 25;
                        if (commonFirst || commonEnd)
                        {
                            if (endpoints.Add((x, node.Address)))
                            {
                                double labelY = sharedY - 33 - (longAddress ? 14 : 0);
                                nodes.Add(Dot(x, sharedY, 0, Ink, radius: 9));
                                if (named) nodes.Add(ShortText(x, labelY, node.HostName, "trace-label"));
                                if (commonFirst) nodes.Add(Text(x, labelY-(named ? 14 : 0), "Same first-hop IP", "trace-label"));
                                nodes.Add(Address(x, sharedY-17, node.Address, "trace-data"));
                            }
                            double top = y < sharedY ? y - 30 - extra : y - 6;
                            nodes.Add(ShortText(x, top, path.Name, "trace-label", path),
                                Text(x, top+16, (commonEnd ? "hop " + Number(hop) + " · " : "") +
                                    Share(node.Count, node.Sent, rawCounts) + " replies", "trace-label"),
                                Latency(x, top+32, node));
                        }
                        else
                        {
                            nodes.Add(loss ? Dot(x, rowY, 0, Sub, " trace-loss", 3) :
                                Dot(x, rowY, path.Shape, path.Color, node.Missing ? " trace-silent" : ""));
                            double labelY = rowY - 31 - (longAddress ? 14 : 0);
                            if (named) nodes.Add(ShortText(x, labelY, node.HostName, "trace-label"));
                            if (node.Reached) nodes.Add(Text(x, labelY-(named ? 14 : 0), "Destination", "trace-label"));
                            nodes.Add(loss ? ShortText(x, rowY-10, node.Address, "trace-data") :
                                    Address(x, rowY-15, node.Address, "trace-data"),
                                Text(x, rowY+(loss ? 18 : 22), Share(node.Count, node.Sent, rawCounts) +
                                    (node.Missing ? " unanswered" : " replies"), "trace-label"),
                                Latency(x, rowY+39, node));
                        }
                        if (!Continues(node)) continue;
                        if (merge != null) Connect(edges, marker, merge, path.Color, false);
                        next = new Point { X = merge?.X ?? x, Y = merge?.Y ?? rowY, Fork = merge != null,
                            Hop = hop, Uncertain = uncertain, Branches = merge != null };
                    }
                    previous = next;
                }
            }
            return chart;
        }

        static void Connect(XElement edges, Point from, Point to, string color, bool uncertain, bool loss = false)
        {
            int dir = Math.Sign(to.X - from.X);
            double end = to.Fork ? to.X : to.X - dir * (loss ? 5 : 11);
            string route = "";
            if (from.Y != to.Y)
            {
                double arrive = to.Fork ? to.X : to.X - dir * Clear;
                double leave = dir * Math.Max(dir * (from.Fork ? from.X : from.X + dir * Clear), dir * (arrive - dir * Gutter));
                double mid = (leave + arrive) / 2.0;
                route = (leave == from.X ? "" : Geometry($" H{leave}")) + Geometry($" C{mid} {from.Y} {mid} {to.Y} {arrive} {to.Y}");
            }
            edges.Add(Element("path", "d", Geometry($"M{from.X} {from.Y}{route} H{end}"),
                "stroke", loss ? Sub : color, "stroke-width", loss ? 1 : 2, "fill", "none",
                "stroke-dasharray", uncertain ? "4 4" : "none"));
            if (!to.Fork && !loss) edges.Add(Element("path", "d", Geometry($"M{end} {to.Y} l{-dir*7} -4 v8 Z"), "fill", color));
        }

        static XElement Dot(double x, double y, int shape, string color, string cls = "", int radius = 6)
        {
            int r = radius;
            var dot = shape == 1 ? Element("rect", "x", x-r, "y", y-r, "width", r*2, "height", r*2) :
                shape == 2 ? Element("polygon", "points", Geometry($"{x},{y-r-2} {x+r+2},{y} {x},{y+r+2} {x-r-2},{y}")) :
                shape == 3 ? Element("polygon", "points", Geometry($"{x},{y-r-1} {x+r+1},{y+r-1} {x-r-1},{y+r-1}")) :
                Element("circle", "cx", x, "cy", y, "r", r);
            dot.Add(new XAttribute("class", "trace-marker" + cls), new XAttribute("stroke", color),
                new XAttribute("fill", "white"), new XAttribute("stroke-width", 2));
            if (cls == " trace-silent") dot.SetAttributeValue("stroke-dasharray", "3 2");
            return dot;
        }

        static XElement SoloStroke(XElement element, string cls, bool gap)
        {
            element.Add(new XAttribute("class", cls + (gap ? " trace-gap" : "")),
                new XAttribute("stroke", gap ? Sub : Accent), new XAttribute("stroke-width", 2), new XAttribute("fill", "none"));
            if (gap) element.SetAttributeValue("stroke-dasharray", "4 4");
            return element;
        }

        static XElement Address(double x, double y, string address, string cls, bool down = false)
        {
            if (address.Length <= 25) return ShortText(x, y, address, cls);
            int split = address.LastIndexOf(':', 24) + 1;
            if (split == 0) split = char.IsHighSurrogate(address[24]) ? 24 : 25;
            string head = address.Substring(0, split), tail = address.Substring(split);
            string shortened = Shorten(tail, 25);
            var label = Text(x, down ? y : y - 14, "", cls,
                Element("tspan", "x", x, "dy", 0, "text", head),
                Element("tspan", "x", x, "dy", 14, "text", shortened));
            if (tail != shortened) label.Add(Element("title", "text", address));
            return label;
        }

        static XElement Latency(double x, double y, Node node)
        {
            string stats = FormatLatency(node.Latency);
            string label = stats.Length > 25 ? FormatLatency(node.Latency, true) : stats;
            var text = ShortText(x, y, label, "trace-data");
            if (stats.Length > 0) text.Add(Element("title", "text", stats + " ms (minimum / average / maximum)"));
            return text;
        }

        static string FormatLatency(double?[] values, bool integer = false) => string.Join(" / ", values.Select(value =>
            !value.HasValue ? "—" : (integer ? Math.Round(value.Value, MidpointRounding.AwayFromZero) : value.Value)
                .ToString(integer ? "#,0" : "#,0.##", CultureInfo.InvariantCulture)));

        static string Share(long count, long sent, bool rawCounts)
        {
            if (rawCounts) return Number(count) + "/" + Number(sent);
            if (sent == 0) return "—";
            double percent = Math.Floor(1000.0 * count / sent + 0.5) / 10.0;
            return count != 0 && percent == 0 ? "<0.1%" : count < sent && percent == 100 ? ">99.9%" :
                percent.ToString("0.#", CultureInfo.InvariantCulture) + "%";
        }

        static XElement ShortText(double x, double y, string text, string cls, SourcePath source = null)
        {
            string shortText = Shorten(text, source == null ? 25 : 23);
            var label = Text(x, y, shortText, cls);
            if (source != null) label.AddFirst(Element("tspan", "fill", source.Color, "text", source.Glyph + " "));
            if (shortText != text) label.Add(Element("title", "text", text));
            return label;
        }

        static string Shorten(string text, int limit)
        {
            if (text.Length <= limit) return text;
            var chars = text.EnumerateRunes().ToArray();
            if (chars.Length <= limit) return text;
            int tail = limit / 2;
            return string.Concat(chars.Take(limit-1-tail)) + "…" + string.Concat(chars.Skip(chars.Length-tail));
        }

        static XElement Text(double x, double y, string text, string cls, params XElement[] children)
        {
            bool heading = cls == "heading", name = cls == "trace-name";
            var label = Element("text", "x", x, "y", y, "class", cls, "font-family", "monospace",
                "font-size", heading || name ? 12 : 11, "text-anchor", heading || cls == "legend" ? "start" : "middle",
                "fill", cls == "trace-label" || cls == "trace-caption" ? Label : Ink, "text", text);
            if (heading || cls == "trace-data") label.SetAttributeValue("font-weight", heading ? "bold" : "600");
            label.Add(children);
            return label;
        }

        static XElement Chart(double width, double height, string label)
        {
            var chart = Element("svg", "role", "img", "aria-label", label);
            Size(chart, width, height);
            return chart;
        }

        public static void Save(string path, byte[] bytes)
        {
            // CreateNew must succeed before we own anything to clean up.
            var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            try
            {
                using (stream) stream.Write(bytes, 0, bytes.Length);
            }
            catch
            {
                File.Delete(path);
                throw;
            }
        }

        [DllImport("libc", SetLastError = true)]
        static extern int mkdir(string path, uint mode);

        // Render a self-contained image in a fresh profile. Neither peer text nor
        // the caller's output path becomes part of a browser argument or markup.
        public static byte[] Png(string browser, byte[] svg)
        {
            var root = XElement.Parse(Encoding.UTF8.GetString(svg));
            double w = (double)root.Attribute("width"), h = (double)root.Attribute("height");
            double scale = Math.Min(1, Math.Min(8192 / Math.Max(w,h), Math.Sqrt(32000000 / (w*h))));
            int width = (int)Math.Ceiling(w * scale), height = (int)Math.Ceiling(h * scale);
            string dir = Path.Combine(Path.GetTempPath(), "network-trace-" + Guid.NewGuid().ToString("N"));
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) Directory.CreateDirectory(dir);
            else if (mkdir(dir, 448) != 0) // 0700 at creation, including on .NET Core 3.1
                throw new IOException("Could not create a private PNG rendering directory.");
            try
            {
                string page = Path.Combine(dir, "graph.html"), output = Path.Combine(dir, "graph.png");
                File.WriteAllText(page, "<!doctype html><meta http-equiv=\"Content-Security-Policy\" " +
                    "content=\"default-src 'none'; img-src data:\"><body leftmargin=\"0\" topmargin=\"0\">" +
                    "<img width=\"" + width + "\" height=\"" + height + "\" src=\"data:image/svg+xml;base64," +
                    Convert.ToBase64String(svg) + "\">");
                var info = new ProcessStartInfo(browser) { UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true };
                foreach (string arg in new[] { "--headless=new", "--no-first-run", "--no-default-browser-check",
                    "--disable-background-networking", "--disable-extensions", "--disable-sync", "--hide-scrollbars",
                    "--force-device-scale-factor=1", "--user-data-dir=" + Path.Combine(dir,"profile"),
                    "--window-size=" + width + "," + height, "--screenshot=" + output, new Uri(page).AbsoluteUri })
                    info.ArgumentList.Add(arg);
                using (var process = Process.Start(info))
                {
                    process.BeginErrorReadLine();
                    process.BeginOutputReadLine();
                    if (!process.WaitForExit(30000))
                    {
                        process.Kill(true);
                        process.WaitForExit(2000);
                        throw new IOException("Browser timed out rendering PNG. Try .svg.");
                    }
                    // Edge on Windows can return from its launcher before the renderer exits.
                    for (int i = 0; process.ExitCode == 0 && i < 100; i++)
                    {
                        try
                        {
                            if (File.Exists(output))
                            {
                                var png = File.ReadAllBytes(output);
                                if (png.Length > 20 && Encoding.ASCII.GetString(png, png.Length - 8, 4) == "IEND")
                                    return png;
                            }
                        }
                        catch (IOException) { } // The renderer may still be writing.
                        System.Threading.Thread.Sleep(100);
                    }
                    throw new IOException("The browser could not render a PNG. Try .svg.");
                }
            }
            finally
            {
                // Give a detached Edge helper time to release its temporary profile.
                for (int i = 0; i < 20 && Directory.Exists(dir); i++)
                {
                    try { Directory.Delete(dir, true); break; }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                    System.Threading.Thread.Sleep(100);
                }
            }
        }

        static void Size(XElement svg, double width, double height)
        {
            svg.SetAttributeValue("width", width);
            svg.SetAttributeValue("height", height);
            svg.SetAttributeValue("viewBox", Geometry($"0 0 {width} {height}"));
        }

        static XElement Element(string name, params object[] parts)
        {
            var node = new XElement(Svg + name);
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i] is XElement child) node.Add(child);
                else
                {
                    string key = (string)parts[i];
                    object value = parts[++i];
                    if (key == "text") node.Add(new XText(Clean((string)value)));
                    else node.SetAttributeValue(key, value);
                }
            }
            return node;
        }

        static string Clean(string text)
        {
            var clean = new StringBuilder(text.Length);
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i+1]))
                    clean.Append(c).Append(text[++i]);
                else if (!XmlConvert.IsXmlChar(c) || char.IsControl(c) || c == '\u061c' || c == '\u200e' || c == '\u200f' ||
                    (c >= '\u202a' && c <= '\u202e') || (c >= '\u2066' && c <= '\u2069')) clean.Append('\ufffd');
                else clean.Append(c);
            }
            return clean.ToString();
        }

        static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
        static string Geometry(FormattableString value) => value.ToString(CultureInfo.InvariantCulture);
    }
}
