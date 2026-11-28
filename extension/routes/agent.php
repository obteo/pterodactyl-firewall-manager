<?php
use Illuminate\Support\Facades\Route;
use PteroHub\Firewall\Controller;
Route::get('/agent/{uuid}',[Controller::class,'poll'])->middleware('throttle:30,1');
