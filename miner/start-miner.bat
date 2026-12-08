@echo off
title AURELIA miner A - mine and sync to seed B
cd /d %~dp0
p2p_node.exe 27180 127.0.0.1:27181 A 2000 20
pause
