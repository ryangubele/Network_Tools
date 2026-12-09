#!/usr/bin/env pwsh
Import-Module ./Network-Tools.psd1 -Force

Write-Host "Testing Invoke-SubnetCalculator..."

# Test 1: /30 network with public IP
Write-Host "`n=== Test 1: 192.0.2.5/30 ===" 
$result = Invoke-SubnetCalculator -Address 192.0.2.5 -Prefix 30
$result | Format-List

# Test 2: Private network /24
Write-Host "`n=== Test 2: 192.168.1.10/24 ===" 
Invoke-SubnetCalculator -Address 192.168.1.10 -Prefix 24 | Format-List

# Test 3: CIDR notation
Write-Host "`n=== Test 3: Using CIDR notation 10.0.0.5/8 ===" 
Invoke-SubnetCalculator 10.0.0.5/8 | Format-List

# Test 4: With subnet mask
Write-Host "`n=== Test 4: Using subnet mask 172.16.5.130 255.255.255.128 ===" 
Invoke-SubnetCalculator -Address 172.16.5.130 -Mask 255.255.255.128 | Format-List

# Test 5: Show all networks
Write-Host "`n=== Test 5: Show all /30 networks ===" 
$result = Invoke-SubnetCalculator 97.186.114.110/30 -ShowAllNetworks
$result.AllNetworks | Select-Object -First 10 | Format-Table

Write-Host "`nAll tests completed successfully!"
