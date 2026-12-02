param ([string]$ModulePath, [string]$Folder, [int]$LocalPort, [int]$PeerPort)

$ErrorActionPreference = 'Stop'
Import-Module $ModulePath -Force
Invoke-BandwidthTest -Peer "127.0.0.1:$PeerPort" -Port $LocalPort -PacketRate 50 -NoDisplay `
    -OutputPath $Folder -PlotFile bwtest-1s.svg -CsvFile bwtest-1s.csv -CsvInterval 1 -CheckpointSeconds 1
