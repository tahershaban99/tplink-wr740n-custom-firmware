# Project Rules — RouterMeter (TL-WR740N v4)

> For full architecture, data structures, API/IPC contracts, theme system, build pipeline, and feature-porting guide, read [ARCHITECTURE.md](ARCHITECTURE.md).

## Automatic Build, Git Commit & Push After Every Change
Whenever you make any code, UI, test, or configuration change in this repository:
1. If anything under `wr740n_custom/` changed and `output/` has not yet been rebuilt for that change, run the full build & verification pipeline in WSL:
   `wsl -d Ubuntu -- bash -c "cd '/mnt/c/Users/Mohamed/Desktop/successful projects/tplink' && bash wr740n_custom/build_final.sh"`
2. Stage the modified source/config/test files together with the updated release artifacts (`output/routermeter-wr740n-v4-sysupgrade.bin`, `output/routermeter-wr740n-v4-factory.bin`, `output/sha256sums.txt`). Do **not** stage stray untracked root binaries, temporary scratch files, or secrets.
3. Commit with a clear, descriptive commit message summarizing the changes, and immediately push to GitHub:
   `git push origin main`
