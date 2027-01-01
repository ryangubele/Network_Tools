$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

Describe 'Certificate tools' -Tag 'CertificateTools', 'WebUI' -Skip:($PSVersionTable.PSVersion -lt [version]'7.1') {
    BeforeAll {
        function ConvertTo-TestPem([string]$Label, [byte[]]$Bytes) {
            "-----BEGIN $Label-----`n$([Convert]::ToBase64String($Bytes, 'InsertLineBreaks'))`n-----END $Label-----`n"
        }

        function Read-TestPem([byte[]]$Bytes, [string]$Label) {
            foreach ($match in [regex]::Matches([Text.Encoding]::ASCII.GetString($Bytes),
                "-----BEGIN $Label-----\s+([A-Za-z0-9+/=\s]+)-----END $Label-----")) {
                ,([Convert]::FromBase64String($match.Groups[1].Value))
            }
        }

        function Invoke-CertificateFile {
            param (
                [string]$Operation, [string]$Format, [byte[]]$Source, [byte[]]$Companion = @(),
                [byte[]]$Chain = @(), [string]$InputPassword = '', [string]$OutputPassword = '',
                [string]$Protection, [hashtable]$Headers = @{}, [switch]$Truncated
            )
            $fields = $Source, $Companion, $Chain, [Text.Encoding]::UTF8.GetBytes($InputPassword),
                [Text.Encoding]::UTF8.GetBytes($OutputPassword)
            $buffer = [IO.MemoryStream]::new()
            $writer = [IO.BinaryWriter]::new($buffer)
            $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post, "$base/certificate-tools/convert")
            try {
                foreach ($field in $fields) { $writer.Write([int]$field.Length) }
                if (!$Truncated) { foreach ($field in $fields) { $writer.Write([byte[]]$field) } }
                $request.Content = [Net.Http.ByteArrayContent]::new($buffer.ToArray())
                $request.Content.Headers.ContentType = [Net.Http.Headers.MediaTypeHeaderValue]::new('application/octet-stream')
                $request.Headers.Add('Origin', $base)
                $request.Headers.Add('X-Network-Tools', '1')
                $request.Headers.Add('X-Certificate-Operation', $Operation)
                if ($Format) { $request.Headers.Add('X-Certificate-Output', $Format) }
                if ($Protection) { $request.Headers.Add('X-Certificate-Protection', $Protection) }
                foreach ($name in $Headers.Keys) { $request.Headers.Add($name, [string]$Headers[$name]) }
                $response = $http.SendAsync($request).GetAwaiter().GetResult()
                try {
                    $bytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                    @{
                        Status = [int]$response.StatusCode
                        Filename = if ($response.Content.Headers.ContentDisposition) {
                            $response.Content.Headers.ContentDisposition.FileName.Trim('"')
                        }
                        NoStore = $response.Headers.CacheControl.NoStore
                        Bytes = $bytes
                        Text = if (!$response.IsSuccessStatusCode) { [Text.Encoding]::UTF8.GetString($bytes) }
                    }
                } finally { $response.Dispose() }
            } finally { $request.Dispose(); $writer.Dispose() }
        }

        function Get-TestFingerprints([byte[]]$Bytes) {
            $items = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
            try {
                $items.Import($Bytes)
                @($items | ForEach-Object Thumbprint | Sort-Object) -join ','
            } finally { foreach ($item in $items) { $item.Dispose() } }
        }

        function Assert-TestPfx([byte[]]$Bytes, [string]$Password, $Certificate, [int]$Count, [string]$IssuerThumbprint) {
            $items = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
            try {
                $items.Import($Bytes, $Password, [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
                $items.Count | Should -Be $Count
                if ($IssuerThumbprint) { $items.Thumbprint | Should -Contain $IssuerThumbprint }
                $identities = @($items | Where-Object HasPrivateKey)
                if (!$Certificate) {
                    $identities.Count | Should -Be 0
                    return
                }
                $identities.Count | Should -Be 1
                $identities[0].Thumbprint | Should -BeExactly $Certificate.Thumbprint
                $challenge = [byte[]](1, 2, 3, 4)
                $private = $public = $null
                try {
                    if ($Certificate.PublicKey.Oid.Value -eq '1.2.840.10045.2.1') {
                        $private = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($identities[0])
                        $public = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate)
                        $public.VerifyData($challenge, $private.SignData($challenge, $hash), $hash) | Should -BeTrue
                    } else {
                        $private = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($identities[0])
                        $public = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
                        $public.VerifyData($challenge, $private.SignData($challenge, $hash, $padding), $hash, $padding) | Should -BeTrue
                    }
                } finally {
                    if ($private) { $private.Dispose() }
                    if ($public) { $public.Dispose() }
                }
            } finally { foreach ($item in $items) { $item.Dispose() } }
        }

        function Read-TestCsr([byte[]]$Bytes) {
            [Security.Cryptography.X509Certificates.CertificateRequest]::LoadSigningRequest(
                $Bytes, $hash, [Security.Cryptography.X509Certificates.CertificateRequestLoadOptions]::UnsafeLoadCertificateExtensions, $padding)
        }

        function Import-TestCsrTemplate([string]$Template, [string]$Syntax) {
            $body = [Text.Encoding]::UTF8.GetBytes($Template)
            $reply = Invoke-CertificateFile csr-import json $body -Headers @{'X-Csr-Template' = $Syntax}
            $reply.Status | Should -Be 200 -Because $reply.Text
            ([Text.Encoding]::UTF8.GetString($reply.Bytes) | ConvertFrom-Json).settings
        }

        function Invoke-TestCsrForm($Settings, [string]$Operation = 'csr-prepare', [string]$Format = 'json',
            [byte[]]$SigningKey = @(), [string]$KeyMode = 'existing', [string]$InputPassword,
            [string]$OutputPassword, [string]$Protection) {
            $body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Settings -Depth 8 -Compress))
            $headers = @{ 'X-Csr-Template' = 'form' }
            if ($Operation -eq 'csr') { $headers['X-Csr-Key'] = $KeyMode }
            $parts = @{ Companion = $SigningKey; InputPassword = $InputPassword; OutputPassword = $OutputPassword
                Protection = $Protection; Headers = $headers }
            Invoke-CertificateFile $Operation $Format $body @parts
        }

        $hash = [Security.Cryptography.HashAlgorithmName]::SHA256
        $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
        $fixturePassword = 'certificate-test-input'
        $outputPassword = 'certificate-test-output'
        $leafKey = [Security.Cryptography.RSA]::Create(2048)
        $rootKey = [Security.Cryptography.RSA]::Create(2048)
        $rootRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Test Root', $rootKey, $hash, $padding)
        $rootRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $validFrom = [datetimeoffset]::UtcNow.AddMinutes(-5)
        $validTo = $validFrom.AddDays(1)
        $root = $rootRequest.CreateSelfSigned($validFrom, $validTo.AddDays(1))
        $leafRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Test Leaf', $leafKey, $hash, $padding)
        $leaf = $leafRequest.Create($root, $validFrom, $validTo, [byte[]]@(1))
        $alternate = $leafRequest.Create($root, $validFrom, $validTo, [byte[]]@(2))
        $identity = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($leaf, $leafKey)
        $publicRoot = [Security.Cryptography.X509Certificates.X509Certificate2]::new($root.RawData)
        $inputChain = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
        $inputChain.AddRange([Security.Cryptography.X509Certificates.X509Certificate2[]]@($identity,$publicRoot))
        $inputPfx = $inputChain.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12, $fixturePassword)
        $multipleIdentities = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
        $multipleIdentities.AddRange([Security.Cryptography.X509Certificates.X509Certificate2[]]@($identity,$root))
        $multiIdentityPfx = $multipleIdentities.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12, $fixturePassword)
        $leafPem = ConvertTo-TestPem CERTIFICATE $leaf.RawData
        $rootPem = ConvertTo-TestPem CERTIFICATE $root.RawData
        $bundlePem = [Text.Encoding]::ASCII.GetBytes($rootPem + $leafPem)
        $leafPemBytes = [Text.Encoding]::ASCII.GetBytes($leafPem)
        $keyDer = $leafKey.ExportPkcs8PrivateKey()
        $keyPem = [Text.Encoding]::ASCII.GetBytes((ConvertTo-TestPem 'PRIVATE KEY' $keyDer))
        $wrongKey = $rootKey.ExportPkcs8PrivateKey()
        $fingerprints = @($leaf.Thumbprint,$root.Thumbprint | Sort-Object) -join ','
        $fixtureOpenSsl = @'
[req]
prompt = no
distinguished_name = subject
req_extensions = extensions
default_md = sha384
[subject]
CN = request.example.test
O = "Certificate test, Inc."
[extensions]
subjectAltName = critical, @names
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,clientAuth
basicConstraints = CA:false
[names]
DNS.1 = request.example.test
IP.1 = 192.0.2.15
URI.1 = https://request.example.test/
'@
        $fixtureCerttool = @'
cn = "request.example.test"
dns_name = "request.example.test"
dns_name = "alternate.example.test"
ip_address = "192.0.2.15"
signing_key
tls_www_server
'@
        . (Join-Path $PSScriptRoot '../TestPorts.ps1')
        $port = Get-AvailableTestPort
        $base = "http://127.0.0.1:$port"
        $manifest = Join-Path $PSScriptRoot '../../Network-Tools.psd1' | Resolve-Path
        $server = Start-ThreadJob -ArgumentList $manifest.Path,$port {
            param ($manifestPath, $serverPort)
            Import-Module $manifestPath
            Start-NetworkToolsWebUI -Port $serverPort -NoBrowser
        }
        $http = [Net.Http.HttpClient]::new()
        $http.Timeout = [timespan]::FromSeconds(25)
        for ($attempt = 0; $attempt -lt 100; $attempt++) {
            try { $catalog = $http.GetStringAsync("$base/tools.json").GetAwaiter().GetResult(); break }
            catch {
                if ($server.State -eq 'Failed') { Receive-Job $server -ErrorAction Stop }
                Start-Sleep -Milliseconds 75
            }
        }
        if (!$catalog) { throw 'The Certificate tools test dashboard did not start.' }
    }

    AfterAll {
        if ($http) { $http.Dispose() }
        if ($server) { Remove-Job $server -Force }
        foreach ($item in @($identity,$alternate,$leaf,$publicRoot,$root,$leafKey,$rootKey)) {
            if ($item) { $item.Dispose() }
        }
    }

    It 'returns a no-store password result without an attachment or echoed passphrase' -Tag 'CertificatePassword' {
        $reply = Invoke-CertificateFile -Operation check-password -Source $inputPfx -InputPassword $fixturePassword
        $reply.Status | Should -Be 200 -Because $reply.Text
        $reply.NoStore | Should -BeTrue
        $reply.Filename | Should -BeNullOrEmpty
        $json = [Text.Encoding]::UTF8.GetString($reply.Bytes)
        $json | Should -Not -Match ([regex]::Escape($fixturePassword))
        $result = $json | ConvertFrom-Json
        $result.Result | Should -Be 'Correct'
        $result.Contents | Should -Match 'Test Leaf'

        $reply = Invoke-CertificateFile -Operation check-password -Source $inputPfx -InputPassword 'wrong'
        $reply.Status | Should -Be 200 -Because $reply.Text
        ([Text.Encoding]::UTF8.GetString($reply.Bytes) | ConvertFrom-Json).Result | Should -Be 'Incorrect'

        $reply = Invoke-CertificateFile -Operation check-password -Source $inputPfx -OutputPassword 'unused'
        $reply.Status | Should -Be 400
        $reply.Text | Should -Not -Match 'unused'
    }

    It 'converts <Kind> to <Format> and preserves the expected certificates' -ForEach @(
        @{ Kind = 'certificates'; Format = 'pem'; ExpectedName = 'certificates.pem' }
        @{ Kind = 'certificates'; Format = 'der'; ExpectedName = 'certificate.der' }
        @{ Kind = 'certificates'; Format = 'base64'; ExpectedName = 'certificate.der.b64' }
        @{ Kind = 'certificates'; Format = 'pkcs7'; ExpectedName = 'certificates.p7b' }
        @{ Kind = 'a PFX'; Format = 'pem'; ExpectedName = 'certificates.pem' }
        @{ Kind = 'a PFX'; Format = 'der'; ExpectedName = 'certificate.der' }
        @{ Kind = 'a PFX'; Format = 'base64'; ExpectedName = 'certificate.der.b64' }
        @{ Kind = 'a PFX'; Format = 'pkcs7'; ExpectedName = 'certificates.p7b' }
    ) {
        $reply = if ($Kind -eq 'a PFX') {
            Invoke-CertificateFile certificates $Format $inputPfx -InputPassword $fixturePassword
        } else {
            $source = if ($Format -in 'der','base64') { $leafPemBytes } else { $bundlePem }
            Invoke-CertificateFile convert $Format $source
        }
        $reply.Status | Should -Be 200 -Because $reply.Text
        $reply.Filename | Should -BeExactly $ExpectedName
        $reply.NoStore | Should -BeTrue
        switch ($Format) {
            der { [Convert]::ToBase64String($reply.Bytes) | Should -BeExactly ([Convert]::ToBase64String($leaf.RawData)) }
            base64 { [Text.Encoding]::ASCII.GetString($reply.Bytes).Trim() | Should -BeExactly ([Convert]::ToBase64String($leaf.RawData)) }
            pem {
                $decoded = @(Read-TestPem $reply.Bytes CERTIFICATE)
                $hashes = @($decoded | ForEach-Object { Get-TestFingerprints $_ } | Sort-Object)
                $hashes -join ',' | Should -BeExactly $fingerprints
                [Text.Encoding]::ASCII.GetString($reply.Bytes) | Should -Not -Match 'PRIVATE KEY'
            }
            pkcs7 { (Get-TestFingerprints $reply.Bytes) | Should -BeExactly $fingerprints }
        }
    }

    It 'round-trips base64 DER and PKCS#7 certificate input' {
        $encoded = [Text.Encoding]::ASCII.GetBytes([Convert]::ToBase64String($leaf.RawData))
        $certificate = Invoke-CertificateFile convert der $encoded
        $certificate.Status | Should -Be 200 -Because $certificate.Text
        [Convert]::ToBase64String($certificate.Bytes) | Should -BeExactly ([Convert]::ToBase64String($leaf.RawData))
        $pkcs7 = $inputChain.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pkcs7)
        $pemBundle = Invoke-CertificateFile convert pem $pkcs7
        $pemBundle.Status | Should -Be 200 -Because $pemBundle.Text
        @(Read-TestPem $pemBundle.Bytes CERTIFICATE).Count | Should -Be 2
    }

    It 'assembles a PFX with the matching key even when its certificate is second in a bundle' {
        $result = Invoke-CertificateFile assemble pfx $bundlePem -Companion $keyPem -Protection aes256 -OutputPassword $outputPassword
        $result.Status | Should -Be 200 -Because $result.Text
        $result.Filename | Should -BeExactly 'certificate.pfx'
        Assert-TestPfx $result.Bytes $outputPassword $leaf 2 $root.Thumbprint
    }

    It 'assembles and repackages a certificate-only PFX' {
        $result = Invoke-CertificateFile assemble pfx $bundlePem -Protection aes256 -OutputPassword $outputPassword
        $result.Status | Should -Be 200 -Because $result.Text
        Assert-TestPfx $result.Bytes $outputPassword $null 2 $root.Thumbprint
        $repacked = Invoke-CertificateFile repack pfx $result.Bytes -InputPassword $outputPassword -Protection aes128 -OutputPassword $fixturePassword
        $repacked.Status | Should -Be 200 -Because $repacked.Text
        Assert-TestPfx $repacked.Bytes $fixturePassword $null 2 $root.Thumbprint
        (Invoke-CertificateFile extract key-pem $repacked.Bytes -Protection plain -InputPassword $fixturePassword).Status |
            Should -Be 400
    }

    It 'repackages a PFX with a new passphrase and preserves the signing identity and chain' {
        $repacked = Invoke-CertificateFile repack pfx $inputPfx -InputPassword $fixturePassword -Protection aes128 -OutputPassword $outputPassword
        $repacked.Status | Should -Be 200 -Because $repacked.Text
        Assert-TestPfx $repacked.Bytes $outputPassword $leaf 2 $root.Thumbprint
        (Invoke-CertificateFile certificates pem $repacked.Bytes -InputPassword $fixturePassword).Status | Should -Be 400
    }

    It 'converts <Operation> to <Format> with <Protection> and preserves the private key' -ForEach @(
        foreach ($operation in 'extract','rekey') {
            foreach ($format in 'key-pem','key-der') {
                foreach ($protection in 'aes256','aes128','plain') {
                    @{ Operation = $operation; Format = $format; Protection = $protection }
                }
            }
        }
    ) {
        $parameters = if ($Operation -eq 'extract') { @{ Source = $inputPfx; InputPassword = $fixturePassword } }
            else { @{ Source = $keyPem } }
        if ($Protection -ne 'plain') { $parameters.OutputPassword = $outputPassword }
        $output = Invoke-CertificateFile $Operation $Format -Protection $Protection @parameters
        $output.Status | Should -Be 200 -Because $output.Text
        $file = if ($Format -eq 'key-pem') { 'private-key.pem' } else { 'private-key.der' }
        $output.Filename | Should -BeExactly $file
        if ($Protection -ne 'plain') {
            (Invoke-CertificateFile rekey key-der $output.Bytes -Protection plain -InputPassword 'wrong-key-password').Status |
                Should -Be 400
        }
        $decoded = Invoke-CertificateFile rekey key-der $output.Bytes -Protection plain -InputPassword ($parameters.OutputPassword ?? '')
        $decoded.Status | Should -Be 200 -Because $decoded.Text
        [Convert]::ToBase64String($decoded.Bytes) | Should -BeExactly ([Convert]::ToBase64String($keyDer))
    }

    It 'assembles a PFX from a certificate, encrypted DER key, and separately supplied chain certificates' {
        $encrypted = Invoke-CertificateFile rekey key-der $keyPem -Protection aes256 -OutputPassword $fixturePassword
        $encrypted.Status | Should -Be 200 -Because $encrypted.Text
        $params = @{ Companion = $encrypted.Bytes; Chain = $root.RawData; InputPassword = $fixturePassword;
            Protection = 'aes256'; OutputPassword = $outputPassword }
        $result = Invoke-CertificateFile assemble pfx $leaf.RawData @params
        $result.Status | Should -Be 200 -Because $result.Text
        Assert-TestPfx $result.Bytes $outputPassword $leaf 2 $root.Thumbprint
    }

    It 'rejects PFX assembly with a nonmatching or ambiguously matching private key' {
        $wrong = Invoke-CertificateFile assemble pfx $leafPemBytes -Companion $wrongKey -Protection aes256 -OutputPassword $outputPassword
        $wrong.Status | Should -Be 400
        $wrong.Text | Should -Match 'private key does not match'
        $wrong.Filename | Should -BeNullOrEmpty
        $ambiguousBundle = [Text.Encoding]::ASCII.GetBytes($leafPem + (ConvertTo-TestPem CERTIFICATE $alternate.RawData))
        $ambiguous = Invoke-CertificateFile assemble pfx $ambiguousBundle -Companion $keyDer -Protection aes256 -OutputPassword $outputPassword
        $ambiguous.Status | Should -Be 400
        $ambiguous.Text | Should -Match 'More than one certificate matches'
        $ambiguous.Filename | Should -BeNullOrEmpty
    }

    It 'rejects single-identity outputs from a multi-identity PFX' {
        $argsMap = @{ Source = $multiIdentityPfx; InputPassword = $fixturePassword }
        $pem = Invoke-CertificateFile certificates pem @argsMap
        $pem.Status | Should -Be 200 -Because $pem.Text
        @(Read-TestPem $pem.Bytes CERTIFICATE).Count | Should -Be 2
        $extract = Invoke-CertificateFile extract key-pem -Protection plain @argsMap
        $repack = Invoke-CertificateFile repack pfx -Protection aes256 -OutputPassword $outputPassword @argsMap
        $der = Invoke-CertificateFile certificates der @argsMap
        foreach ($reply in $extract,$repack,$der) {
            $reply.Status | Should -Be 400
            $reply.Text | Should -Match 'requires a PFX with a single certificate and private key'
            $reply.Filename | Should -BeNullOrEmpty
        }
    }

    It 'rejects <Case> with a no-store error and no attachment' -ForEach @(
        @{ Case = 'a malformed certificate'; Operation = 'convert'; Format = 'pem'; Scenario = 'certificate' }
        @{ Case = 'a truncated DER certificate'; Operation = 'convert'; Format = 'pem'; Scenario = 'der' }
        @{ Case = 'a malformed PFX'; Operation = 'certificates'; Format = 'pem'; Scenario = 'pfx' }
        @{ Case = 'a malformed private key'; Operation = 'rekey'; Format = 'key-pem'; Scenario = 'key'; Protection = 'plain' }
        @{ Case = 'an invalid PFX passphrase'; Operation = 'certificates'; Format = 'pem'; Scenario = 'password' }
        @{ Case = 'an output format outside the matrix'; Operation = 'rekey'; Format = 'pkcs7'; Scenario = 'format' }
        @{ Case = 'a missing output passphrase'; Operation = 'assemble'; Format = 'pfx'; Scenario = 'required'; Protection = 'aes256' }
        @{ Case = 'an ambiguous DER certificate output'; Operation = 'convert'; Format = 'der'; Scenario = 'bundle' }
        @{ Case = 'incomplete binary request framing'; Operation = 'convert'; Format = 'der'; Scenario = 'truncated' }
    ) {
        $params = if ($Protection) { @{ Protection = $Protection } } else { @{} }
        $data = switch ($Scenario) {
            certificate { ,([Text.Encoding]::UTF8.GetBytes('invalid base64 certificate')) }
            der { ,([byte[]]@(0x30, 0x81, 0xff)) }
            pfx { ,$leaf.RawData }
            key { ,([Text.Encoding]::UTF8.GetBytes('-----BEGIN PRIVATE KEY-----')) }
            password { $params.InputPassword = 'incorrect-password'; ,$inputPfx }
            format { ,$keyPem }
            bundle { ,$bundlePem }
            truncated { $params.Truncated = $true; ,$leafPemBytes }
            default { ,$leafPemBytes }
        }
        $reply = Invoke-CertificateFile $Operation $Format $data @params
        $reply.Status | Should -Be 400 -Because $reply.Text
        $reply.NoStore | Should -BeTrue
        $reply.Filename | Should -BeNullOrEmpty
        $reply.Text | Should -Not -Match 'incorrect-password|PRIVATE KEY-----'
    }

    It 'signs and verifies a PEM CSR with an existing encrypted key and OpenSSL template' -Skip:($PSVersionTable.PSVersion -lt [version]'7.3') {
        $settings = Import-TestCsrTemplate $fixtureOpenSsl openssl
        $encrypted = Invoke-CertificateFile rekey key-der $keyPem -Protection aes128 -OutputPassword $fixturePassword
        $encrypted.Status | Should -Be 200 -Because $encrypted.Text
        $params = @{ Operation = 'csr'; Format = 'pem'; SigningKey = $encrypted.Bytes }
        (Invoke-TestCsrForm $settings -InputPassword 'incorrect-key-password' @params).Status | Should -Be 400
        $reply = Invoke-TestCsrForm $settings -InputPassword $fixturePassword @params
        $reply.Status | Should -Be 200 -Because $reply.Text
        $reply.Filename | Should -BeExactly 'request.csr'
        $request = Read-TestCsr (Read-TestPem $reply.Bytes 'CERTIFICATE REQUEST')
        $request.SubjectName.Name | Should -Match 'request\.example\.test'
        [Convert]::ToBase64String($request.PublicKey.EncodedKeyValue.RawData) |
            Should -BeExactly ([Convert]::ToBase64String($leaf.PublicKey.EncodedKeyValue.RawData))
        $extensions = $request.CertificateExtensions
        $extensions.Oid.Value | Should -Contain '2.5.29.15'
        $extensions.Oid.Value | Should -Contain '2.5.29.37'
        $extensions.Oid.Value | Should -Contain '2.5.29.19'
        $san = $extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        $san.Critical | Should -BeTrue
        $san.Format($true) | Should -Match 'request\.example\.test'
        $san.Format($true) | Should -Match '192\.0\.2\.15'
    }

    It 'uses the actual existing signing key for RSA-only TLS template usage' -Skip:($PSVersionTable.PSVersion -lt [version]'7.3') {
        $body = [Text.Encoding]::UTF8.GetBytes('{}')
        $reply = Invoke-CertificateFile csr-profile json $body -Headers @{'X-Csr-Template' = 'tls-server'; 'X-Csr-Key' = 'existing'}
        $reply.Status | Should -Be 200 -Because $reply.Text
        $settings = ([Text.Encoding]::UTF8.GetString($reply.Bytes) | ConvertFrom-Json -AsHashtable).settings
        $settings.keyUsage | Should -Be 'digitalSignature'
        $settings.subject = @(@{ name = 'CN'; value = 'profile.example.test' })

        $ecdsa = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        try {
            foreach ($case in @(
                @{ Key = $ecdsa.ExportPkcs8PrivateKey(); UseDefault = $true; Encipherment = $false }
                @{ Key = $keyDer; UseDefault = $true; Encipherment = $true }
                @{ Key = $keyDer; UseDefault = $false; Encipherment = $false }
            )) {
                $settings.useRsaKeyUsageDefault = $case.UseDefault
                $reply = Invoke-TestCsrForm $settings -Operation csr -Format der -SigningKey $case.Key
                $reply.Status | Should -Be 200 -Because $reply.Text
                $extension = (Read-TestCsr $reply.Bytes).CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.15' }
                $usage = [Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new($extension, $extension.Critical).KeyUsages
                $usage.HasFlag([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature) | Should -BeTrue
                $usage.HasFlag([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyEncipherment) | Should -Be $case.Encipherment
            }
        } finally { $ecdsa.Dispose() }
    }

    It 'generates a verifiable <KeyMode> CSR and a matching key from a <Syntax> template' -Skip:($PSVersionTable.PSVersion -lt [version]'7.3') -ForEach @(
        @{ KeyMode = 'rsa'; Syntax = 'openssl'; Format = 'pem'; RequestName = 'request.csr'; Protection = 'aes256'; ExpectedBits = 2048 }
        @{ KeyMode = 'ec256'; Syntax = 'certtool'; Format = 'der'; RequestName = 'request.der'; Protection = 'plain'; ExpectedBits = 256 }
        @{ KeyMode = 'ec384'; Syntax = 'openssl'; Format = 'der'; RequestName = 'request.der'; Protection = 'aes128'; ExpectedBits = 384 }
    ) {
        $config = if ($Syntax -eq 'openssl') { $fixtureOpenSsl } else { $fixtureCerttool }
        $settings = Import-TestCsrTemplate $config $Syntax
        $keyPassword = if ($Protection -eq 'plain') { '' } else { $fixturePassword }
        $csrParams = @{ Operation = 'csr'; KeyMode = $KeyMode; Protection = $Protection; OutputPassword = $keyPassword }
        $reply = Invoke-TestCsrForm $settings -Format $Format @csrParams
        $reply.Status | Should -Be 200 -Because $reply.Text
        $reply.Filename | Should -BeExactly 'csr-and-key.zip'
        $archive = [IO.Compression.ZipArchive]::new([IO.MemoryStream]::new($reply.Bytes), [IO.Compression.ZipArchiveMode]::Read)
        try {
            @($archive.Entries.Name | Sort-Object) | Should -Be @('private-key.pem',$RequestName)
            $zipFiles = @{}
            foreach ($entry in $archive.Entries) {
                $stream = $entry.Open()
                $copy = [IO.MemoryStream]::new()
                try { $stream.CopyTo($copy); $zipFiles[$entry.Name] = $copy.ToArray() }
                finally { $stream.Dispose(); $copy.Dispose() }
            }
        } finally { $archive.Dispose() }
        $csrBytes = if ($Format -eq 'der') { ,$zipFiles[$RequestName] }
            else { Read-TestPem $zipFiles[$RequestName] 'CERTIFICATE REQUEST' }
        $request = Read-TestCsr $csrBytes
        $san = $request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        $san.Format($true) | Should -Match 'request\.example\.test'
        if ($Syntax -eq 'certtool') { $san.Format($true) | Should -Match 'alternate\.example\.test' }
        $signer = [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($rootKey, $padding)
        $certificate = $request.Create($root.SubjectName, $signer, $validFrom, $validTo, [byte[]]@(3))
        try {
            $publicKey = if ($KeyMode -eq 'rsa') {
                [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certificate)
            } else {
                [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($certificate)
            }
            $publicKey | Should -Not -BeNullOrEmpty
            try {
                $keyBits = if ($KeyMode -eq 'rsa') { $publicKey.ExportParameters($false).Modulus.Length * 8 }
                    else { $publicKey.KeySize }
                $keyBits | Should -Be $ExpectedBits
            } finally { $publicKey.Dispose() }
            $pfxParams = @{ Companion = $zipFiles['private-key.pem']; Protection = 'aes256'
                InputPassword = $keyPassword; OutputPassword = $outputPassword }
            $pfx = Invoke-CertificateFile assemble pfx $certificate.RawData @pfxParams
            $pfx.Status | Should -Be 200 -Because $pfx.Text
            Assert-TestPfx $pfx.Bytes $outputPassword $certificate 1
        } finally { $certificate.Dispose() }
    }

    It 'rejects a config import with <Case>' -ForEach @(
        @{ Case = 'invalid UTF-8'; Syntax = 'openssl'; Scenario = 'utf8' }
        @{ Case = 'a missing OpenSSL subject section'; Syntax = 'openssl'; Scenario = 'section' }
        @{ Case = 'an OpenSSL include directive'; Syntax = 'openssl'; Scenario = 'include' }
        @{ Case = 'OpenSSL variable expansion'; Syntax = 'openssl'; Scenario = 'variable' }
        @{ Case = 'an invalid alternative name'; Syntax = 'openssl'; Scenario = 'san' }
        @{ Case = 'an unsupported GnuTLS template field'; Syntax = 'certtool'; Scenario = 'unknown' }
    ) {
        $config = if ($Syntax -eq 'openssl') { $fixtureOpenSsl } else { $fixtureCerttool }
        switch ($Scenario) {
            section { $config = $config.Replace('[subject]','[wrong]') }
            include { $config = ".include sample.cnf`n$config" }
            variable { $config = $config.Replace('CN = request.example.test','CN = $ENV::PRIVATE_TEMPLATE_VALUE') }
            san { $config = $config.Replace('192.0.2.15','invalid-ip') }
            unknown { $config += "`nunknown_field = value" }
        }
        $source = if ($Scenario -eq 'utf8') { ,([byte[]]@(0xff, 0xfe, 0xff)) } else { ,([Text.Encoding]::UTF8.GetBytes($config)) }
        $reply = Invoke-CertificateFile csr-import json $source -Headers @{ 'X-Csr-Template' = $Syntax }
        $reply.Status | Should -Be 400 -Because $reply.Text
        $reply.Filename | Should -BeNullOrEmpty
        $reply.NoStore | Should -BeTrue
    }

    It 'rejects a template sent directly for signing, a malformed signing key, and a missing key passphrase' {
        $template = [Text.Encoding]::UTF8.GetBytes($fixtureOpenSsl)
        $raw = Invoke-CertificateFile csr pem $template -Companion $keyDer -Headers @{
            'X-Csr-Template' = 'openssl'; 'X-Csr-Key' = 'existing'
        }
        $settings = Import-TestCsrTemplate $fixtureOpenSsl openssl
        $invalidKey = Invoke-TestCsrForm $settings -Operation csr -Format pem -SigningKey ([byte[]]@(0x30, 0x81, 0xff))
        $missingPassword = Invoke-TestCsrForm $settings -Operation csr -Format pem -KeyMode rsa -Protection aes128
        foreach ($reply in $raw,$invalidKey,$missingPassword) {
            $reply.Status | Should -Be 400
            $reply.Filename | Should -BeNullOrEmpty
            $reply.NoStore | Should -BeTrue
        }
    }

    It 'round-trips the compatible settings through both formats and signs directly from the form' -Skip:($PSVersionTable.PSVersion -lt [version]'7.3') {
        $settings = @{
            subject = @(
                @{ name = 'CN'; value = 'from-form.example.test' }
                @{ name = 'OU'; value = 'First group' }
                @{ name = 'OU'; value = 'Second group' }
                @{ name = '2.5.4.12'; value = 'Custom field' }
            )
            san = @(
                @{ name = 'dns'; value = 'from-form.example.test' }
                @{ name = 'ip'; value = '192.0.2.22' }
                @{ name = 'uri'; value = 'https://example.test/a,b' }
            )
            keyUsage = @('digitalSignature','keyCertSign')
            keyUsageCritical = $true
            extendedKeyUsage = @('serverAuth','1.3.6.1.4.1.12345.1')
            ca = $true
            pathLength = 0
            basicConstraintsCritical = $true
        }
        $reply = Invoke-TestCsrForm $settings
        $reply.Status | Should -Be 200 -Because $reply.Text
        $reply.NoStore | Should -BeTrue
        $prepared = [Text.Encoding]::UTF8.GetString($reply.Bytes) | ConvertFrom-Json
        foreach ($syntax in 'openssl','certtool') {
            $prepared.$syntax.error | Should -BeNullOrEmpty
            $template = [Text.Encoding]::UTF8.GetBytes($prepared.$syntax.text)
            $loaded = Invoke-CertificateFile csr-import json $template -Headers @{'X-Csr-Template' = $syntax}
            $loaded.Status | Should -Be 200 -Because $loaded.Text
            $restored = [Text.Encoding]::UTF8.GetString($loaded.Bytes) | ConvertFrom-Json
            (ConvertTo-Json $restored.settings -Depth 8 -Compress) |
                Should -BeExactly (ConvertTo-Json $prepared.settings -Depth 8 -Compress)
        }
        $signed = Invoke-TestCsrForm $settings -Operation csr -Format der -SigningKey $keyDer
        $signed.Status | Should -Be 200 -Because $signed.Text
        $request = Read-TestCsr $signed.Bytes
        $request.SubjectName.Name | Should -Match 'from-form\.example\.test'
        $request.SubjectName.Name | Should -Match 'Second group'
        $names = $request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        $names.Format($true) | Should -Match '192\.0\.2\.22'
        $names.Format($true) | Should -Match 'https://example\.test/a,b'
        $constraints = $request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' }
        $constraints = [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($constraints, $constraints.Critical)
        $constraints.CertificateAuthority | Should -BeTrue
        $constraints.HasPathLengthConstraint | Should -BeTrue
        $constraints.PathLengthConstraint | Should -Be 0
    }

    It 'exports all OpenSSL settings and explains why a certtool export would lose values' {
        $settings = @{
            subject = @(@{ name = 'CN'; value = 'advanced.example.test' }, @{ name = 'O'; value = 'Lab "A" \ $ group' },
                @{ name = '1.2.3.4.5'; value = 'Unknown DN field' })
            san = @(@{ name = 'dns'; value = 'advanced.example.test' })
            sanCritical = $true
            keyUsage = @('encipherOnly')
            extendedKeyUsage = @('clientAuth')
            extendedKeyUsageCritical = $true
            ca = $false
            ski = $true
            rsaBits = 3072
            digest = 'sha384'
        }
        $reply = Invoke-TestCsrForm $settings
        $reply.Status | Should -Be 200 -Because $reply.Text
        $prepared = [Text.Encoding]::UTF8.GetString($reply.Bytes) | ConvertFrom-Json
        $prepared.certtool.text | Should -BeNullOrEmpty
        foreach ($detail in 'digest','RSA key size','critical subject alternative names','critical extended key usage',
            'noncritical key usage','encipherOnly','CA:FALSE','subject key identifier','subject OID 1.2.3.4.5') {
            $prepared.certtool.error | Should -Match ([regex]::Escape($detail))
        }
        $loaded = Invoke-CertificateFile csr-import json ([Text.Encoding]::UTF8.GetBytes($prepared.openssl.text)) -Headers @{
            'X-Csr-Template' = 'openssl'
        }
        $loaded.Status | Should -Be 200 -Because $loaded.Text
        $restored = [Text.Encoding]::UTF8.GetString($loaded.Bytes) | ConvertFrom-Json
        (ConvertTo-Json $restored.settings -Depth 8 -Compress) |
            Should -BeExactly (ConvertTo-Json $prepared.settings -Depth 8 -Compress)
    }

    It 'rejects <Case> both when validating and when signing from the form' -ForEach @(
        @{ Case = 'an empty subject'; Settings = @{ subject = @() } }
        @{ Case = 'an invalid subject OID'; Settings = @{ subject = @(@{ name = '9.2.3'; value = 'test' }) } }
        @{ Case = 'a path length on an end entity'; Settings = @{ subject = @(@{ name = 'CN'; value = 'test' }); ca = $false; pathLength = 1 } }
        @{ Case = 'an invalid alternative name'; Settings = @{ subject = @(@{ name = 'CN'; value = 'test' }); san = @(@{ name = 'ip'; value = 'invalid-ip' }) } }
    ) {
        $check = Invoke-TestCsrForm $Settings
        $sign = Invoke-TestCsrForm $Settings -Operation csr -Format pem -SigningKey $keyDer
        foreach ($reply in $check,$sign) {
            $reply.Status | Should -Be 400
            $reply.NoStore | Should -BeTrue
            $reply.Filename | Should -BeNullOrEmpty
        }
    }

    It 'rejects the ambiguous or unrepresentable <Type> SAN <Value>' -Tag 'StrictNetworkInput' -ForEach @(
        @{ Type = 'ip'; Value = '10'; Message = 'not a valid IPv4 address' }
        @{ Type = 'ip'; Value = '192.168.001.010'; Message = 'Did you mean 192.168.1.10?' }
        @{ Type = 'ip'; Value = 'fe80::1%eth0'; Message = 'scope ID' }
        @{ Type = 'dns'; Value = 'test.10'; Message = 'not a valid IPv4 address' }
        @{ Type = 'uri'; Value = 'https://127.1/'; Message = 'not a valid IPv4 address' }
    ) {
        $settings = @{ subject = @(@{ name = 'CN'; value = 'test' }); san = @(@{ name = $Type; value = $Value }) }
        $check = Invoke-TestCsrForm $settings
        $sign = Invoke-TestCsrForm $settings -Operation csr -Format pem -SigningKey $keyDer
        foreach ($reply in $check,$sign) {
            $reply.Status | Should -Be 400
            $reply.Text | Should -Match ([regex]::Escape($Message))
        }
    }

    It 'synchronizes editable configs and starts from a template, file, or TLS endpoint in the web UI' {
        if (!('TlsInspectorPeer' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot '../fixtures/TlsInspectorPeer.cs') }
        $certificate = if ($IsWindows) { [Security.Cryptography.X509Certificates.X509Certificate2]::new($identity.Export('Pfx')) } else { $identity }
        $peer = [TlsInspectorPeer]::new($certificate, [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new(), 'Tls12')
        try {
            $file = Join-Path $TestDrive 'old.pem'
            [IO.File]::WriteAllBytes($file, $leafPemBytes)
            $output = & node (Join-Path $PSScriptRoot 'csr-form-fixture.cjs') $base $file "127.0.0.1:$($peer.Port)" 2>&1
            if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
        } finally {
            $peer.Dispose()
            if ($IsWindows) { $certificate.Dispose() }
        }
    }
}
