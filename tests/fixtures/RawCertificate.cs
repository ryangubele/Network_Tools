using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography.X509Certificates;

// Builds a structurally valid X.509 certificate for algorithms .NET cannot sign with, such as
// ML-DSA, SLH-DSA, or composite signatures. The key and signature bytes are placeholders.
public static class RawCertificate
{
    public static byte[] Build(string keyOid, int keyLength, string signatureOid, string subject, string issuer) =>
        Build(Tlv(0x30, Tlv(0x30, Oid(keyOid)), Tlv(0x03, new byte[] { 0 }.Concat(new byte[keyLength]).ToArray())), signatureOid, subject, issuer);

    // Uses a real SubjectPublicKeyInfo, for example from RSA.ExportSubjectPublicKeyInfo, with any signature algorithm.
    public static byte[] Build(byte[] subjectPublicKeyInfo, string signatureOid, string subject, string issuer)
    {
        var algorithm = Tlv(0x30, Oid(signatureOid));
        var now = DateTime.UtcNow;
        var tbs = Tlv(0x30,
            Tlv(0xA0, Tlv(0x02, new byte[] { 2 })),
            Tlv(0x02, new byte[] { 0x01, 0x23, 0x45 }),
            algorithm,
            new X500DistinguishedName("CN=" + issuer).RawData,
            Tlv(0x30, Time(now.AddDays(-1)), Time(now.AddDays(30))),
            new X500DistinguishedName("CN=" + subject).RawData,
            subjectPublicKeyInfo);
        return Tlv(0x30, tbs, algorithm, Tlv(0x03, new byte[65]));
    }

    private static byte[] Time(DateTime time) => Tlv(0x17, System.Text.Encoding.ASCII.GetBytes(time.ToString("yyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture) + "Z"));

    private static byte[] Oid(string value)
    {
        var arcs = value.Split('.').Select(long.Parse).ToArray();
        var body = new List<byte> { (byte)(arcs[0] * 40 + arcs[1]) };
        foreach (var arc in arcs.Skip(2))
        {
            var chunk = new Stack<byte>();
            chunk.Push((byte)(arc & 0x7f));
            for (long rest = arc >> 7; rest > 0; rest >>= 7) chunk.Push((byte)(0x80 | (rest & 0x7f)));
            body.AddRange(chunk);
        }
        return Tlv(0x06, body.ToArray());
    }

    private static byte[] Tlv(int tag, params byte[][] parts)
    {
        var content = parts.SelectMany(part => part).ToArray();
        var result = new List<byte> { (byte)tag };
        if (content.Length < 128) result.Add((byte)content.Length);
        else
        {
            var length = BitConverter.GetBytes(content.Length).Reverse().SkipWhile(b => b == 0).ToArray();
            result.Add((byte)(0x80 | length.Length));
            result.AddRange(length);
        }
        result.AddRange(content);
        return result.ToArray();
    }
}
