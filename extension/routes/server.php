<?php
use Illuminate\Support\Facades\Route;
use PteroHub\Firewall\ServerController;
Route::get('/access',[ServerController::class,'access']);
Route::get('/policy',[ServerController::class,'show']);
Route::put('/policy',[ServerController::class,'save']);
