using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace NetworkTools
{
#if !NETWORK_TOOLS_PS70
    using System.Formats.Asn1;
#endif

    public static partial class CertificateTools
    {
        private const int FileLimit = 4 * 1024 * 1024;
        private const int Iterations = 100000;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

#if !NETWORK_TOOLS_PS70
        private const int PasswordLimit = 4096;
        private const int FieldCount = 5;
        private const int HeaderSize = FieldCount * sizeof(int);
        private static readonly SemaphoreSlim Slots = new SemaphoreSlim(2);

        public static void Begin(HttpListenerContext context, string origin,
            Func<string, string, int, int, CancellationToken, byte[]> readLeaf, string host, string serverName, int port)
        {
            var request = context.Request;
            var response = context.Response;
            if (!IPAddress.IsLoopback(request.RemoteEndPoint.Address) ||
                request.Headers["Origin"] != origin ||
                request.Headers["X-Network-Tools"] != "1" || request.Url.Query.Length != 0)
            {
                response.StatusCode = 403;
                response.Close();
                return;
            }
            if (request.ContentType != "application/octet-stream")
            {
                response.StatusCode = 415;
                response.Close();
                return;
            }
            if (request.ContentLength64 < HeaderSize ||
                request.ContentLength64 > HeaderSize + 3 * FileLimit + 2 * PasswordLimit)
            {
                response.StatusCode = 413;
                response.Close();
                return;
            }
            if (!Slots.Wait(0))
            {
                response.StatusCode = 503;
                response.Close();
                return;
            }
            _ = Task.Run(() => Handle(context, readLeaf, host, serverName, port));
        }

        private static async Task Handle(HttpListenerContext context,
            Func<string, string, int, int, CancellationToken, byte[]> readLeaf, string host, string serverName, int port)
        {
            var request = context.Request;
            var response = context.Response;
            var fields = new byte[FieldCount][];
            char[] inputPassword = null;
            char[] outputPassword = null;
            byte[] output = null;
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            using var abort = deadline.Token.Register(response.Abort);
            try
            {
                var operation = request.Headers["X-Certificate-Operation"];
                var format = request.Headers["X-Certificate-Output"];
                var protection = request.Headers["X-Certificate-Protection"];
                var template = request.Headers["X-Csr-Template"];
                var csrKey = request.Headers["X-Csr-Key"];
                bool csr = operation == "csr";
                bool checkPassword = operation == "check-password";
                bool csrSource = operation == "csr-source";
                bool csrPrepareWithKey = operation == "csr-prepare" && csrKey == "existing";
                bool csrSettings = csrSource || operation is "csr-import" or "csr-prepare" or "csr-profiles" or "csr-profile";
                if (operation == "csr-import" && template != "openssl" && template != "certtool")
                    throw new InputError("Choose OpenSSL or GnuTLS certtool template syntax.");
                if (protection == null && (format == "aes256" || format == "aes128" || format == "plain"))
                {
                    protection = format;
                    format = operation == "assemble" || operation == "repack" ? "pfx" : "key-pem";
                }
                string filename = csrSettings || checkPassword ? null : csr ? CsrDownloadName(format, protection, template, csrKey) :
                    DownloadName(operation, format, protection);
                var header = new byte[HeaderSize];
                await ReadExactly(request.InputStream, header, deadline.Token).ConfigureAwait(false);
                var sizes = new int[FieldCount];
                long total = HeaderSize;
                for (int i = 0; i < sizes.Length; i++)
                {
                    sizes[i] = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(i * sizeof(int)));
                    if (sizes[i] < 0 || sizes[i] > (i < 3 ? FileLimit : PasswordLimit))
                        throw new InputError("A certificate, key, or passphrase exceeds the size limit.");
                    total += sizes[i];
                }
                if (total != request.ContentLength64 || sizes[0] == 0 ||
                    (!csr && !csrPrepareWithKey && operation != "assemble" && (sizes[1] != 0 || sizes[2] != 0)) ||
                    (csrPrepareWithKey && (sizes[1] == 0 || sizes[2] != 0)) ||
                    (csr && (sizes[0] > CsrTemplateLimit || sizes[2] != 0 ||
                        (csrKey == "existing" ? sizes[1] == 0 : sizes[1] != 0 || sizes[3] != 0))) ||
                    (csrSettings && (sizes[0] > (csrSource ? 2 * 1024 * 1024 : CsrTemplateLimit) ||
                        (!csrPrepareWithKey && sizes[3] != 0) || sizes[4] != 0 || protection != null)) ||
                    (checkPassword && (sizes[4] != 0 || format != null || protection != null)) ||
                    ((operation == "convert" || (operation == "assemble" && sizes[1] == 0)) && sizes[3] != 0) ||
                    ((protection == null || protection == "plain") && sizes[4] != 0))
                    throw new InputError("The submitted files or passphrases do not match the selected operation.");

                for (int i = 0; i < sizes.Length; i++)
                {
                    fields[i] = new byte[sizes[i]];
                    await ReadExactly(request.InputStream, fields[i], deadline.Token).ConfigureAwait(false);
                }
                inputPassword = Utf8.GetChars(fields[3]);
                outputPassword = Utf8.GetChars(fields[4]);
                output = operation switch
                {
                    "check-password" => JsonSerializer.SerializeToUtf8Bytes(CheckPassword(fields[0], inputPassword, deadline.Token)),
                    "csr-source" => Utf8.GetBytes(CsrFromSource(readLeaf == null ? fields[0] : FetchCsrLeaf(readLeaf, host, serverName, port, deadline.Token))),
                    "csr-profiles" => ListCsrProfiles(),
                    "csr-profile" => Utf8.GetBytes(StartCsr(template, csrKey)),
                    "csr-import" => PrepareCsr(fields[0], template),
                    "csr-prepare" => PrepareCsr(fields[0], "form", csrPrepareWithKey ? fields[1] : null, inputPassword),
                    _ => Process(operation, format, protection, fields, inputPassword, outputPassword, csrKey)
                };
                response.ContentType = csrSettings || checkPassword ? "application/json; charset=utf-8" : "application/octet-stream";
                if (checkPassword) response.Headers["Cache-Control"] = "no-store";
                if (filename != null) response.Headers["Content-Disposition"] = "attachment; filename=\"" + filename + "\"";
                response.ContentLength64 = output.Length;
                await response.OutputStream.WriteAsync(output, 0, output.Length, deadline.Token).ConfigureAwait(false);
            }
            catch (InputError error) { ReplyError(response, 400, error.Message); }
            catch (DecoderFallbackException) { ReplyError(response, 400, "The file or passphrase contains invalid text encoding."); }
            catch (JsonException) { ReplyError(response, 400, "The CSR form contains invalid data. Check the fields and try again."); }
            catch (AsnContentException) { ReplyError(response, 400, "The file contains invalid DER."); }
            catch (ArgumentException) { ReplyError(response, 400, "A file or template contains an invalid value."); }
            catch (CryptographicException) { ReplyError(response, 400, "The file or passphrase could not be read. Check the format and passphrase."); }
            catch (OperationCanceledException) { response.Abort(); }
            catch (IOException) { response.Abort(); }
            catch (HttpListenerException) { response.Abort(); }
            catch (Exception) { ReplyError(response, 500, "Certificate tools could not complete the operation."); }
            finally
            {
                foreach (byte[] field in fields)
                    if (field != null) CryptographicOperations.ZeroMemory(field);
                if (inputPassword != null) Array.Clear(inputPassword, 0, inputPassword.Length);
                if (outputPassword != null) Array.Clear(outputPassword, 0, outputPassword.Length);
                if (output != null) CryptographicOperations.ZeroMemory(output);
                try { response.Close(); }
                catch (ObjectDisposedException) { }
                finally { Slots.Release(); }
            }
        }

        private static byte[] FetchCsrLeaf(Func<string, string, int, int, CancellationToken, byte[]> readLeaf,
            string host, string serverName, int port, CancellationToken cancellation)
        {
            try { return readLeaf(host, serverName, port, 10000, cancellation); }
            catch (Exception error) when (!cancellation.IsCancellationRequested)
            {
                throw new InputError("Could not fetch the TLS certificate. Check the host and TLS port, or choose a certificate file. " + error.Message);
            }
        }

        private static async Task ReadExactly(Stream stream, byte[] data, CancellationToken cancellation)
        {
            int offset = 0;
            while (offset < data.Length)
            {
                int count = await stream.ReadAsync(data, offset, data.Length - offset, cancellation).ConfigureAwait(false);
                if (count == 0) throw new InputError("The upload ended before all fields arrived.");
                offset += count;
            }
        }

        private static void ReplyError(HttpListenerResponse response, int status, string message)
        {
            try
            {
                response.StatusCode = status;
                response.ContentType = "text/plain; charset=utf-8";
                byte[] body = Utf8.GetBytes(message);
                response.ContentLength64 = body.Length;
                response.OutputStream.Write(body, 0, body.Length);
            }
            catch (Exception error) when (error is HttpListenerException || error is IOException ||
                error is InvalidOperationException || error is ProtocolViolationException) { }
        }
#endif

        private static string DownloadName(string operation, string format, string protection)
        {
            bool encrypted = protection == "aes256" || protection == "aes128";
            switch (operation)
            {
                case "assemble":
                case "repack":
                    if (format == "pfx" && encrypted) return "certificate.pfx";
                    break;
                case "extract":
                case "rekey":
                    if (encrypted || protection == "plain")
                    {
                        if (format == "key-pem") return "private-key.pem";
                        if (format == "key-der") return "private-key.der";
                    }
                    break;
                case "convert":
                case "certificates":
                    if (protection != null) break;
                    switch (format)
                    {
                        case "pem": return "certificates.pem";
                        case "der": return "certificate.der";
                        case "base64": return "certificate.der.b64";
                        case "pkcs7": return "certificates.p7b";
                    }
                    break;
            }
            throw new InputError("Choose a supported input and output format.");
        }

        public static void ConvertFile(string source, string destination, string format, string privateKey, string chain,
            SecureString inputPassphrase, SecureString outputPassphrase, string protection, bool overwrite)
        {
            if (string.IsNullOrEmpty(protection)) protection = null;
            if (!overwrite && File.Exists(destination))
                throw new InputError("The output file already exists. Use -Force to replace it.");

            var fields = new byte[3][];
            char[] inputPassword = null;
            char[] outputPassword = null;
            byte[] output = null;
            try
            {
                fields[0] = ReadConversionFile(source);
                bool pfxInput = IsBinaryPfx(fields[0]);
                bool pfxOutput = format == "pfx";
                bool keyOutput = format == "key-pem" || format == "key-der";
                bool assemble = pfxOutput && !pfxInput;
                bool hasKey = !string.IsNullOrEmpty(privateKey);
                if (!assemble && (hasKey || !string.IsNullOrEmpty(chain)))
                    throw new InputError("Use -PrivateKeyPath or -ChainPath when assembling a PFX from certificates.");
                if (inputPassphrase != null && !pfxInput && !keyOutput && !(assemble && hasKey))
                    throw new InputError("Use -InputPassword with a PFX or private key.");

                string operation;
                if (pfxOutput) operation = assemble ? "assemble" : "repack";
                else if (keyOutput) operation = pfxInput ? "extract" : "rekey";
                else operation = pfxInput ? "certificates" : "convert";
                DownloadName(operation, format, protection);
                if (assemble)
                {
                    fields[1] = hasKey ? ReadConversionFile(privateKey) : Array.Empty<byte>();
                    fields[2] = string.IsNullOrEmpty(chain) ? Array.Empty<byte>() : ReadConversionFile(chain);
                }
                inputPassword = CopyPassphrase(inputPassphrase);
                outputPassword = CopyPassphrase(outputPassphrase);
                output = Process(operation, format, protection, fields, inputPassword, outputPassword, null);
                WriteConversionFile(destination, output, pfxOutput || keyOutput, overwrite);
            }
            catch (DecoderFallbackException) { throw new InputError("The file contains invalid text encoding."); }
#if !NETWORK_TOOLS_PS70
            catch (AsnContentException) { throw new InputError("The file contains invalid DER."); }
#endif
            catch (CryptographicException)
            {
                throw new InputError("The file or passphrase could not be read. Check the format and passphrase.");
            }
            finally
            {
                foreach (byte[] field in fields)
                    if (field != null) CryptographicOperations.ZeroMemory(field);
                if (inputPassword != null) Array.Clear(inputPassword, 0, inputPassword.Length);
                if (outputPassword != null) Array.Clear(outputPassword, 0, outputPassword.Length);
                if (output != null) CryptographicOperations.ZeroMemory(output);
            }
        }

        private static bool IsBinaryPfx(byte[] data)
        {
            if (data[0] != 0x30) return false;
            try { return X509Certificate2.GetCertContentType(data) == X509ContentType.Pkcs12; }
            catch (CryptographicException) { return false; }
        }

        private static byte[] ReadConversionFile(string path)
        {
            using var stream = File.OpenRead(path);
            long length = stream.Length;
            if (length == 0 || length > FileLimit)
                throw new InputError("Choose a nonempty certificate or key file up to 4 MiB: " + path);
            var data = new byte[(int)length];
            try
            {
                int offset = 0;
                while (offset < data.Length)
                {
                    int count = stream.Read(data, offset, data.Length - offset);
                    if (count == 0) throw new IOException("The input file changed during conversion: " + path);
                    offset += count;
                }
                return data;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(data);
                throw;
            }
        }

        private static char[] CopyPassphrase(SecureString secret)
        {
            if (secret == null) return Array.Empty<char>();
            IntPtr pointer = Marshal.SecureStringToGlobalAllocUnicode(secret);
            try
            {
                var password = new char[secret.Length];
                Marshal.Copy(pointer, password, 0, password.Length);
                return password;
            }
            finally { Marshal.ZeroFreeGlobalAllocUnicode(pointer); }
        }

        [DllImport("libc", SetLastError = true)]
        private static extern int open(string path, int flags, int mode);

        private static void WriteConversionFile(string path, byte[] data, bool privateOutput, bool overwrite)
        {
            string temp = Path.Combine(Path.GetDirectoryName(path), ".cert-" + Path.GetRandomFileName());
            bool created = false;
            try
            {
                if (privateOutput && RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                {
                    const int writeOnly = 1, create = 0x40, exclusive = 0x80, closeOnExec = 0x80000;
                    const int ownerReadWrite = 0x180;
                    int fd = open(temp, writeOnly | create | exclusive | closeOnExec, ownerReadWrite);
                    if (fd < 0) throw new IOException("Could not create a private output file in " + Path.GetDirectoryName(path),
                        new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
                    created = true;
                    using var handle = new SafeFileHandle((IntPtr)fd, true);
                    using var file = new FileStream(handle, FileAccess.Write);
                    file.Write(data, 0, data.Length);
                }
                else
                {
                    using var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    created = true;
                    file.Write(data, 0, data.Length);
                }
                File.Move(temp, path, overwrite);
                created = false;
            }
            finally { if (created) File.Delete(temp); }
        }

        private static byte[] Process(string operation, string format, string protection, byte[][] fields,
            char[] inputPassword, char[] outputPassword, string csrKey)
        {
            var certificates = new X509Certificate2Collection();
            try
            {
                if (Array.IndexOf(inputPassword, '\0') >= 0 || Array.IndexOf(outputPassword, '\0') >= 0)
                    throw new InputError("Passphrases cannot contain null characters.");

                PbeParameters encryption = null;
                if (protection == "aes128" || protection == "aes256")
                {
                    encryption = new PbeParameters(
                        protection == "aes128" ? PbeEncryptionAlgorithm.Aes128Cbc : PbeEncryptionAlgorithm.Aes256Cbc,
                        HashAlgorithmName.SHA256, Iterations);
                    if (outputPassword.Length == 0)
                        throw new InputError("Enter a passphrase for the encrypted output.");
                }

                switch (operation)
                {
#if !NETWORK_TOOLS_PS70
                    case "csr":
                        return CreateCsr(format, csrKey, fields[0], fields[1], inputPassword, outputPassword, encryption);
#endif
                    case "convert":
                        ImportPublic(certificates, fields[0]);
                        return ExportPublic(certificates, format);
                    case "assemble":
                        ImportPublic(certificates, fields[0]);
                        using (var key = fields[1].Length == 0 ? null : ImportPrivateKey(fields[1], inputPassword))
                        {
                            var leaf = key == null ? null : FindMatchingCertificate(certificates, key);
                            if (fields[2].Length != 0) ImportPublic(certificates, fields[2]);
                            return ExportPfx(certificates, leaf, key, outputPassword, encryption);
                        }
                    case "rekey":
                        using (var key = ImportPrivateKey(fields[0], inputPassword))
                            return ExportKey(key, format, outputPassword, encryption);
                    default:
                        ImportPfx(certificates, fields[0], inputPassword, operation != "certificates");
                        if (operation == "certificates" && format != "der" && format != "base64")
                            return ExportPublic(certificates, format);

#if NETWORK_TOOLS_PS70
                        if (certificates.Count > 1 && RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                            CheckPfxKeyCount(fields[0], inputPassword);
#endif
                        var identity = FindIdentity(certificates);
                        if (operation == "certificates") return ExportPublic(certificates, format, identity);
                        if (identity == null && operation == "repack")
                            return ExportPfx(certificates, null, null, outputPassword, encryption);
                        if (identity == null)
                            throw new InputError("The PFX contains no certificate with a private key.");
                        using (var key = GetKey(identity, true))
                        {
                            if (key == null)
                                throw new InputError("The PFX private key could not be opened. Supported algorithms are RSA, ECDSA, and DSA.");
                            return operation == "extract" ? ExportKey(key, format, outputPassword, encryption, fromPfx: true)
                                : ExportPfx(certificates, identity, key, outputPassword, encryption);
                        }
                }
            }
            finally
            {
                foreach (X509Certificate2 certificate in certificates) certificate.Dispose();
            }
        }

        private static X509Certificate2 FindIdentity(X509Certificate2Collection certificates)
        {
            X509Certificate2 identity = null;
            foreach (X509Certificate2 certificate in certificates)
            {
                if (!certificate.HasPrivateKey) continue;
                if (identity != null)
                    throw new InputError("This output requires a PFX with a single certificate and private key.");
                identity = certificate;
            }
            return identity;
        }

        private static X509Certificate2 FindMatchingCertificate(X509Certificate2Collection certificates, AsymmetricAlgorithm key)
        {
            byte[] subjectKey = key.ExportSubjectPublicKeyInfo();
            X509Certificate2 match = null;
            foreach (X509Certificate2 cert in certificates)
            {
                using var candidate = GetKey(cert, false);
                if (candidate == null || !subjectKey.AsSpan().SequenceEqual(candidate.ExportSubjectPublicKeyInfo())) continue;
                if (match != null && !match.Equals(cert))
                    throw new InputError("More than one certificate matches this key. Supply one matching certificate and put the issuers in the chain file.");
                match = cert;
            }
            return match ?? throw new InputError("The private key does not match any input certificate.");
        }

        private static AsymmetricAlgorithm GetKey(X509Certificate2 certificate, bool privateKey)
        {
            switch (certificate.PublicKey.Oid.Value)
            {
                case "1.2.840.113549.1.1.1":
                    return privateKey ? certificate.GetRSAPrivateKey() : certificate.GetRSAPublicKey();
                case "1.2.840.10045.2.1":
                    return privateKey ? certificate.GetECDsaPrivateKey() : certificate.GetECDsaPublicKey();
                case "1.2.840.10040.4.1":
                    return privateKey ? certificate.GetDSAPrivateKey() : certificate.GetDSAPublicKey();
                default:
                    return null;
            }
        }

        private static AsymmetricAlgorithm ImportPrivateKey(byte[] input, char[] password)
        {
            if (input[0] == 0x30)
            {
#if NETWORK_TOOLS_PS70
                bool encrypted = IsEncryptedKeyDer(input);
#else
                var sequence = new AsnReader(input, AsnEncodingRules.BER).ReadSequence();
                bool encrypted = sequence.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence);
#endif
                return ReadPrivateKey(input, encrypted ? "ENCRYPTED PRIVATE KEY" : "PRIVATE KEY", password);
            }
            var text = Utf8.GetChars(input);
            byte[] der = null;
            try
            {
                ReadOnlySpan<char> pem = text.AsSpan().Trim();
                if (!pem.IsEmpty && pem[0] == '\uFEFF') pem = pem.Slice(1).TrimStart();
                if (!PemEncoding.TryFind(pem, out PemFields block))
                    throw new InputError("Use a PEM or PKCS#8 DER private key. Convert legacy encrypted PEM keys to encrypted PKCS#8 first.");
                string label = pem[block.Label].ToString();
                if (label != "PRIVATE KEY" && label != "ENCRYPTED PRIVATE KEY" &&
                    label != "RSA PRIVATE KEY" && label != "EC PRIVATE KEY")
                    throw new InputError("Use a PKCS#8, RSA PKCS#1, or EC SEC 1 PEM private key.");
                if (pem[..block.Location.Start].IndexOf("-----BEGIN ".AsSpan()) >= 0 ||
                    pem[block.Location.End..].IndexOf("-----BEGIN ".AsSpan()) >= 0)
                    throw new InputError("Supply a file containing one private key.");
                der = new byte[block.DecodedDataLength];
                if (!Convert.TryFromBase64Chars(pem[block.Base64Data], der, out _))
                    throw new InputError("The private-key PEM is invalid.");

                return ReadPrivateKey(der, label, password);
            }
            finally
            {
                Array.Clear(text, 0, text.Length);
                if (der != null) CryptographicOperations.ZeroMemory(der);
            }
        }

        private static AsymmetricAlgorithm ReadPrivateKey(byte[] der, string label, ReadOnlySpan<char> password)
        {
            var readers = label == "RSA PRIVATE KEY" ? new Func<AsymmetricAlgorithm>[] { RSA.Create } :
                label == "EC PRIVATE KEY" ? new Func<AsymmetricAlgorithm>[] { ECDsa.Create } :
                new Func<AsymmetricAlgorithm>[] { RSA.Create, ECDsa.Create, DSA.Create };
            foreach (var create in readers)
            {
                var key = create();
                bool imported = false;
                try
                {
                    int read;
                    switch (label)
                    {
                        case "RSA PRIVATE KEY": ((RSA)key).ImportRSAPrivateKey(der, out read); break;
                        case "EC PRIVATE KEY": ((ECDsa)key).ImportECPrivateKey(der, out read); break;
                        case "ENCRYPTED PRIVATE KEY": key.ImportEncryptedPkcs8PrivateKey(password, der, out read); break;
                        default: key.ImportPkcs8PrivateKey(der, out read); break;
                    }
                    imported = read == der.Length;
                    if (imported) return key;
                }
                catch (CryptographicException) { }
                finally { if (!imported) key.Dispose(); }
            }
            throw new InputError("Could not open the private key. Check its passphrase, format, and key algorithm.");
        }

        private static byte[] ExportKey(AsymmetricAlgorithm key, string format, char[] password, PbeParameters encryption, bool fromPfx = false)
        {
            bool plain = encryption == null;
#if NETWORK_TOOLS_PS70
            byte[] der = plain ? ExportPlainKeyLegacy(key, fromPfx) : key.ExportEncryptedPkcs8PrivateKey(password, encryption);
#else
            byte[] der = plain ? key.ExportPkcs8PrivateKey() : key.ExportEncryptedPkcs8PrivateKey(password, encryption);
#endif
            if (format == "key-der") return der;
            try
            {
                char[] pem = PemEncoding.Write(plain ? "PRIVATE KEY" : "ENCRYPTED PRIVATE KEY", der);
                try { return Utf8.GetBytes(pem); }
                finally { Array.Clear(pem, 0, pem.Length); }
            }
            finally { CryptographicOperations.ZeroMemory(der); }
        }

        private static void ImportPfx(X509Certificate2Collection certificates, byte[] input, char[] password, bool exportable)
        {
            if (X509Certificate2.GetCertContentType(input) != X509ContentType.Pkcs12)
                throw new InputError("Choose a binary PKCS#12 file (.pfx or .p12).");
#pragma warning disable SYSLIB0057
            var flags = X509KeyStorageFlags.EphemeralKeySet;
            if (exportable) flags |= X509KeyStorageFlags.Exportable;
#if NETWORK_TOOLS_PS70
            // .NET Core 3.1 requires a string passphrase for collection import.
            certificates.Import(input, new string(password), flags);
#else
            certificates.Import(input.AsSpan(), password.AsSpan(), flags);
#endif
#pragma warning restore SYSLIB0057
        }

        private static byte[] ExportPfx(X509Certificate2Collection certificates, X509Certificate2 leaf,
            AsymmetricAlgorithm key, char[] password, PbeParameters encryption)
        {
            if (certificates.Count == 0) throw new InputError("The file contains no certificates.");
            var publicContents = new Pkcs12SafeContents();
            var pfx = new Pkcs12Builder();
            var included = new HashSet<string>(StringComparer.Ordinal);
            if (leaf != null)
            {
                var hash = leaf.GetCertHash(HashAlgorithmName.SHA256);
                var localKeyId = new Pkcs9LocalKeyId(hash);
                included.Add(BitConverter.ToString(hash));
                publicContents.AddCertificate(leaf).Attributes.Add(localKeyId);
                var keyContents = new Pkcs12SafeContents();
                keyContents.AddShroudedKey(key, password.AsSpan(), encryption).Attributes.Add(localKeyId);
                pfx.AddSafeContentsUnencrypted(keyContents);
            }
            foreach (X509Certificate2 certificate in certificates)
                if (included.Add(BitConverter.ToString(certificate.GetCertHash(HashAlgorithmName.SHA256))))
                    publicContents.AddCertificate(certificate);
            pfx.AddSafeContentsEncrypted(publicContents, password.AsSpan(), encryption);
            pfx.SealWithMac(password.AsSpan(), HashAlgorithmName.SHA256, Iterations);
            return pfx.Encode();
        }

        private static void ImportPublic(X509Certificate2Collection certificates, byte[] input)
        {
            if (input[0] == 0x30)
            {
                ImportPublicDer(certificates, input);
                return;
            }
            char[] text = Utf8.GetChars(input);
            try
            {
                ReadOnlySpan<char> pem = text.AsSpan().Trim();
                if (!pem.IsEmpty && pem[0] == '\uFEFF') pem = pem.Slice(1).TrimStart();
                var rest = pem;
                bool hasPem = false;
                int certificateNumber = 1;
                while (PemEncoding.TryFind(rest, out PemFields block))
                {
                    RejectIncompleteCertificate(rest[..block.Location.Start], certificateNumber);
                    hasPem = true;
                    var label = rest[block.Label];
                    bool isCertificate = label.SequenceEqual("CERTIFICATE".AsSpan());
                    if (!isCertificate && !label.SequenceEqual("PKCS7".AsSpan()))
                        throw new InputError("Supply a certificate-only file for public conversion or PFX assembly.");
                    ImportPublicBase64(certificates, rest[block.Base64Data]);
                    if (isCertificate) certificateNumber++;
                    rest = rest[block.Location.End..];
                }
                RejectIncompleteCertificate(rest, certificateNumber);
                if (!hasPem) ImportPublicBase64(certificates, pem);
            }
            finally { Array.Clear(text, 0, text.Length); }
        }

        private static void RejectIncompleteCertificate(ReadOnlySpan<char> text, int certificateNumber)
        {
            var beginMarker = "-----BEGIN CERTIFICATE-----".AsSpan();
            int begin = text.IndexOf(beginMarker);
            if (begin < 0) return;

            var remainder = text.Slice(begin + beginMarker.Length);
            int end = remainder.IndexOf("-----END CERTIFICATE-----".AsSpan());
            int nextBegin = remainder.IndexOf(beginMarker);
            string problem = end < 0 || (nextBegin >= 0 && nextBegin < end)
                ? "starts but has no matching END CERTIFICATE line."
                : "contains invalid PEM encoding.";
            throw new InputError($"Certificate {certificateNumber} of the bundle {problem} " +
                "The file may have been cut off or copied only partly. Re-export or recopy the full certificate chain.");
        }

        private static void ImportPublicBase64(X509Certificate2Collection certificates, ReadOnlySpan<char> text)
        {
            byte[] decoded = new byte[(text.Length / 4) * 3];
            try
            {
                if (!Convert.TryFromBase64Chars(text, decoded, out int length))
                    throw new InputError("The file contains invalid certificate encoding.");
                ImportPublicDer(certificates, decoded.AsSpan(0, length));
            }
            finally { CryptographicOperations.ZeroMemory(decoded); }
        }

        private static void ImportPublicDer(X509Certificate2Collection certificates, ReadOnlySpan<byte> der)
        {
#if NETWORK_TOOLS_PS70
            byte[] data = der.ToArray();
            try { ImportPublicDerLegacy(certificates, data); }
            finally { CryptographicOperations.ZeroMemory(data); }
#else
            var type = X509Certificate2.GetCertContentType(der);
            if (type != X509ContentType.Cert && type != X509ContentType.Pkcs7)
                throw new InputError("Use a public X.509 certificate or a PKCS#7 certificate bundle.");
            int count = certificates.Count;
#pragma warning disable SYSLIB0057
            certificates.Import(der, ReadOnlySpan<char>.Empty, X509KeyStorageFlags.EphemeralKeySet);
#pragma warning restore SYSLIB0057
            if (certificates.Count == count) throw new InputError("The file contains no certificates.");
#endif
        }

        private static byte[] ExportPublic(X509Certificate2Collection certificates, string format, X509Certificate2 selected = null)
        {
            if (certificates.Count == 0) throw new InputError("The file contains no certificates.");
            if (format == "pkcs7") return certificates.Export(X509ContentType.Pkcs7);
            if (format == "pem")
            {
                var pem = new StringBuilder();
                foreach (X509Certificate2 certificate in certificates)
                    pem.Append(PemEncoding.Write("CERTIFICATE", certificate.RawData)).Append('\n');
                return Utf8.GetBytes(pem.ToString());
            }
            if (selected == null && certificates.Count != 1)
                throw new InputError("DER output requires a single certificate. Choose PEM or PKCS#7 for a bundle.");
            byte[] der = (selected ?? certificates[0]).RawData;
            return format == "der" ? der : Utf8.GetBytes(Convert.ToBase64String(der) + "\n");
        }

        private sealed class InputError : Exception
        {
            internal InputError(string message) : base(message) { }
        }
    }
}
