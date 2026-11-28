<?php
use Illuminate\Support\Facades\Route;
use PteroHub\Firewall\Controller;
Route::get('/nodes',[Controller::class,'nodes']);
Route::get('/nodes/{uuid}',[Controller::class,'show']);
Route::put('/nodes/{uuid}',[Controller::class,'save']);
Route::post('/nodes/{uuid}/rollback',[Controller::class,'rollback']);
Route::post('/nodes/{uuid}/enroll',[Controller::class,'enroll']);

use PteroHub\Firewall\ServerController;
Route::get('/nodes/{uuid}/servers',[ServerController::class,'adminServers']);
Route::put('/nodes/{uuid}/servers/{serverUuid}',[ServerController::class,'delegate']);
