$env:NETWORK_TOOLS_TEST_NO_ELEVATION = '1'

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../Network-Tools.psd1') -Force
    if (!('NetworkToolsTest.AgentErrorHandler' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkToolsTest {
    public sealed class AgentErrorHandler : HttpMessageHandler {
        readonly int size;
        readonly bool stall;
        public AgentErrorHandler(int size, bool stall = false) { this.size = size; this.stall = stall; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) {
            Stream body = stall ? (Stream)new StallStream() : new MemoryStream(Enumerable.Repeat((byte)'x', size).ToArray());
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { Content = new StreamContent(body) });
        }
    }
    public sealed class StallStream : Stream {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token) {
            await Task.Delay(Timeout.Infinite, token);
            return 0;
        }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long length) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
'@
    }
}

Describe 'Local command stop boundaries' -Tag CommandStopEdges {
    It 'does not launch another traceroute probe after the round pause is canceled' {
        InModuleScope Network-Tools {
            $originalTask = (Get-Item Function:script:New-NetworkTraceTask).ScriptBlock
            $originalProbe = (Get-Item Function:script:Initialize-NetworkTraceProbe).ScriptBlock
            $script:TraceStopForTest = [Threading.CancellationTokenSource]::new()
            $script:TraceLaunchesForTest = 0
            try {
                Set-Item Function:script:Initialize-NetworkTraceProbe -Value { param($Kind) $null }
                Set-Item Function:script:New-NetworkTraceTask -Value {
                    param($Item, $Transport)
                    if (!$Item.Hop) {
                        $script:TraceStopForTest.CancelAfter(100)
                        return [Threading.Tasks.Task]::Delay(1000, $Transport.Token)
                    }
                    $script:TraceLaunchesForTest++
                    [Threading.Tasks.Task]::FromResult([pscustomobject]@{
                        Status = 'Success'; Address = $Transport.Target; RoundtripTime = 1; CaptureMethod = 'Test'
                    })
                }
                Invoke-NetworkTraceroute 127.0.0.1 -Probe ICMP -Count 2 -MaxHops 1 -AsObject -StopToken $script:TraceStopForTest.Token | Out-Null
                $script:TraceLaunchesForTest | Should -Be 1
            } finally {
                Set-Item Function:script:New-NetworkTraceTask -Value $originalTask
                Set-Item Function:script:Initialize-NetworkTraceProbe -Value $originalProbe
                $script:TraceStopForTest.Dispose()
            }
        }
    }

    It 'uses the pipeline stop while constructing an SNMP table' {
        InModuleScope Network-Tools {
            $original = (Get-Item Function:script:Get-NetworkToolsPipelineStopToken).ScriptBlock
            $script:SnmpStopForTest = [Threading.CancellationTokenSource]::new()
            $script:SnmpStopForTest.Cancel()
            try {
                Set-Item Function:script:Get-NetworkToolsPipelineStopToken -Value {
                    param($Cmdlet)
                    $script:SnmpStopForTest.Token
                }
                $events = @(Invoke-SnmpServer -Port 0 -Object @{ Oid = '1.3.6.1.2.1.1.1.0'; Type = 'OctetString'; Value = 'test' })
                $events | Should -BeNullOrEmpty
            } finally {
                Set-Item Function:script:Get-NetworkToolsPipelineStopToken -Value $original
                $script:SnmpStopForTest.Dispose()
            }
        }
    }

    It 'bounds streamed agent HTTP error bodies and preserves short errors' {
        InModuleScope Network-Tools {
            $small = [Net.Http.HttpClient]::new([NetworkToolsTest.AgentErrorHandler]::new(5))
            $large = [Net.Http.HttpClient]::new([NetworkToolsTest.AgentErrorHandler]::new(65537))
            try {
                { Invoke-NetworkToolsAgentHttp $small 'http://127.0.0.1:12345/mcp' -Stream -TimeoutMs 1000 } | Should -Throw 'xxxxx'
                { Invoke-NetworkToolsAgentHttp $large 'http://127.0.0.1:12345/mcp' -Stream -TimeoutMs 1000 } | Should -Throw '*exceeded 64 KiB*'
            } finally { $small.Dispose(); $large.Dispose() }
        }
    }

    It 'times out a stalled streamed agent HTTP error body' {
        InModuleScope Network-Tools {
            $outerStop = [Threading.CancellationTokenSource]::new()
            $client = [Net.Http.HttpClient]::new([NetworkToolsTest.AgentErrorHandler]::new(0, $true))
            $client.Timeout = [Threading.Timeout]::InfiniteTimeSpan
            try {
                $outerStop.CancelAfter(1500)
                { Invoke-NetworkToolsAgentHttp $client 'http://127.0.0.1:12345/mcp' -Stream -TimeoutMs 100 -StopToken $outerStop.Token } |
                    Should -Throw '*error response timed out*'
            } finally {
                $client.Dispose()
                $outerStop.Dispose()
            }
        }
    }

    It 'stops a scan worker waiting for its ready signal' {
        InModuleScope Network-Tools {
            $original = (Get-Command Start-NetworkScanWorker).ScriptBlock
            $originalIcmp = (Get-Command Test-NetworkToolsLinuxIcmp).ScriptBlock
            $worker = @{}
            $stop = [Threading.CancellationTokenSource]::new()
            try {
                Set-Item Function:Test-NetworkToolsLinuxIcmp -Value { param($Family) $true }
                Start-NetworkScanWorker $worker ([Threading.CancellationToken]::new($true))
                $source = $original.ToString()
                $readyLine = "[Console]::WriteLine('ready')"
                if (!$source.Contains($readyLine)) { throw 'The scan worker ready line changed.' }
                Set-Item Function:Start-NetworkScanWorker -Value ([scriptblock]::Create($source.Replace($readyLine, "Start-Sleep -Seconds 5; $readyLine")))
                $stop.CancelAfter(100)
                $clock = [Diagnostics.Stopwatch]::StartNew()
                Start-NetworkScanWorker $worker $stop.Token
                $clock.Stop()
                $clock.ElapsedMilliseconds | Should -BeLessThan 1500
                $worker.Process | Should -BeNullOrEmpty
            } finally {
                Stop-NetworkScanWorker $worker
                Set-Item Function:Start-NetworkScanWorker -Value $original
                Set-Item Function:Test-NetworkToolsLinuxIcmp -Value $originalIcmp
                $stop.Dispose()
                if ($worker.Assembly) { [IO.File]::Delete($worker.Assembly) }
                if ($worker.Directory) { [IO.Directory]::Delete($worker.Directory) }
            }
        }
    }
}
