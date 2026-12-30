# État d'une VM (test de restaurabilité) : alimentation, pulsation du service d'intégration, adresses vues.
$vm = Get-VM -Id $a.vm_id
Out-Result ([ordered]@{ state = [string]$vm.State; heartbeat = [string]$vm.Heartbeat; uptime_s = [int64]$vm.Uptime.TotalSeconds;
  ips = @(Get-VMNetworkAdapter -VM $vm | ForEach-Object { $_.IPAddresses }) })
