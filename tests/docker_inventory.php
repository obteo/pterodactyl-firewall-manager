<?php
require __DIR__.'/../extension/src/DockerInventory.php';
use PteroHub\Firewall\DockerInventory as D;
function check($ok,$label){if(!$ok){fwrite(STDERR,"FAIL $label\n");exit(1);} echo "PASS $label\n";}
$net=['available'=>true,'networks'=>[['name'=>'pterodactyl_nw','cidr'=>'172.18.0.0/16','ports'=>[['udp',28960,'172.18.0.3',28960],['tcp',3306,'172.18.0.2',13306]]],['name'=>'custom','cidr'=>'172.20.0.0/16','ports'=>[]]]];
$p=['port'=>'28960','protocol'=>'udp'];
check(D::matchingCidrs(D::parse(json_encode($net)),$p)===['172.18.0.0/16'],'actual network');
check(D::matchingCidrs(D::parse(json_encode($net)),['port'=>'3306','protocol'=>'tcp'])===['172.18.0.0/16'],'translated port');
check(D::matchingCidrs(D::parse(json_encode($net)),['port'=>'13306','protocol'=>'tcp'])===[],'not public port');
$net['networks'][1]['ports']=[['udp',28960,'172.20.0.3',28960]];
check(count(D::matchingCidrs(D::parse(json_encode($net)),$p))===2,'ambiguous');
check(D::parse('{"available":false,"networks":[]}')===null,'unavailable');
$net['networks'][1]['ports'][0][2]='172.18.0.3';
check(D::parse(json_encode($net))===null,'reject inconsistent binding');
check(D::contains('0.0.0.0/0','192.0.2.5')&&!D::contains('172.20.0.0/16','172.18.0.3'),'CIDR coverage');
