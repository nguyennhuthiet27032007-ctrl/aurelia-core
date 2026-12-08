@echo off
title AURELIA one-click mine (seed + miner in parallel)
cd /d %~dp0
echo Starting seed B and miner A in parallel...
start "AURELIA-SEED-B-27181" p2p_node.exe 27181 "" B 0
timeout /t 2 /nobreak >nul
p2p_node.exe 27180 127.0.0.1:27181 A 2000 20
echo.
echo DONE. Check the seed B window: sync-in accepted 2000 blocks.
pause
