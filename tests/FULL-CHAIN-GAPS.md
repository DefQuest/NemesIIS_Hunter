# Known gaps of the full-chain work

- Task 4 (injected page files seen in $MFT) is NOT implemented. A .compiled file created just after an attack request inside 'Temporary ASP.NET Files' never reaches the file-history loop, so no FILE row appears. The reason was not found (the J rows for that entry seem to be filtered before the loop). The test that describes it was removed; the code change was reverted. To try again: instrument $jRows right after its final filter, then $lives.
