<?php
// Standalone validation unit tests; Laravel framework is not bundled.
namespace Illuminate\Validation { class ValidationException extends \Exception { public static function withMessages($m): self { return new self(json_encode($m)); } } }
namespace {
require __DIR__.'/../extension/src/ServerPolicy.php';
use PteroHub\Firewall\ServerPolicy;
$allocations=[['id'=>9,'ip'=>'203.0.113.1','port'=>28960,'primary'=>true]];
$rule=['priority'=>100,'action'=>'deny','protocol'=>'udp','source'=>'geo','values'=>['IT','DE'],'enabled'=>true,'description'=>'Test'];
$input=[['allocation_id'=>9,'ip'=>'203.0.113.2','port'=>3306,'default_tcp'=>'allow','default_udp'=>'deny','rules'=>[$rule]]];
$clean=ServerPolicy::clean($input,$allocations);
if($clean[0]['ip']!=='203.0.113.1'||$clean[0]['port']!==28960||$clean[0]['rules'][0]['values']!==['DE','IT']) throw new \RuntimeException('Server-owned allocation or normalization failed');
if(ServerPolicy::current($clean,[['id'=>9,'ip'=>'203.0.113.1','port'=>3306]])!==[]) throw new \RuntimeException('Reassigned allocation not rejected');
foreach(['foreign allocation','invalid country','duplicate priority','invalid source','invalid action'] as $test) {
    $bad=$input;
    switch($test){case 'foreign allocation':$bad[0]['allocation_id']=10;break;case 'invalid country':$bad[0]['rules'][0]['values']=['DE;id'];break;case 'duplicate priority':$bad[0]['rules'][]=$rule;break;case 'invalid source':$bad[0]['rules'][0]['source']='ip';$bad[0]['rules'][0]['values']=['1.2.3.4 -j ACCEPT'];break;case 'invalid action':$bad[0]['rules'][0]['action']='ACCEPT';break;}
    try{ServerPolicy::clean($bad,$allocations);throw new \RuntimeException('Accepted '.$test);}catch(\Illuminate\Validation\ValidationException $e){}
}
echo "PHP: 7 validation checks passed\n";
}
