@echo off
title AURELIA seed node B - listening :27181 - close this window to stop
cd /d %~dp0
p2p_node.exe 27181 "" B 0
pause
