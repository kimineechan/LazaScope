# Changelog

## Unreleased

A German window, off unless it is asked for.

- The window can be shown in German, with `--lang de` or `LAZASCOPE_LANG=de`. Nothing is taken from the language of Windows, so a copy that was not told stays English, and the reports, the lists and the command line stay English in either case.
- The English text is the key of the translation table, in `internal/i18n`, and is written in plain Go, so it builds and is tested on every platform. A text without a German entry is shown in English. A test fails if a text the window asks for has no entry, or if the placeholders of an entry do not match the English text.
- Every message is translated as a whole sentence, with placeholders where a name or a number goes in, so no message is left half German and half English. A part that is only shown when there is something to report, such as the number of answers from the last week, is an entry of its own. A message that becomes part of a saved report, such as the phrase a comparison is marked with, stays English.
- The names of the list views stay English inside the program and are translated only where the choice is shown, so the comparison of a view with its English name is unchanged. `internal/winui` stays free of the translation.

## 1.0.2 - 2026-11-28

Antivirus programs took LazaScope for the things it looks for.

- The lists LazaScope works from are carried packed inside the programs, and no longer as readable text: the file names of mining programs and how the addresses of mining pools begin, where wallets keep their files, the wallet programs, the wallets' names and the numbers of the real extensions, the cryptocurrency services whose sites are copied, the 2,048 recovery words, the remote-control programs, the words that scripts and commands give themselves away with, the pieces of a command line that the live watch looks for, the browsers' folders, the clipboard test's made-up addresses, and the made-up pieces of the `--demo` PC, among them its scrambled PowerShell command. Antivirus programs that judge a file by the text in it had reported version 1.0.1 as a coin miner and a password stealer.
- Nothing that LazaScope finds or says has changed. For the made-up PC, the report in all three kinds, the scan, the wallets, the timeline, the protections, the camera and microphone list and the ATT&CK layers are the same as version 1.0.1's, letter for letter apart from the times, and so are the lists of rules and detections.
- The lists are text files in `internal/lists/plain`, for anyone to read. A test fails if what the programs carry ever differs from them, and the build fails if a piece of a list, of seven letters or more, can be read in a built program. LazaScope's own code is not packed or scrambled.
- `lazascope-cli lists` prints the lists that a program carries.
- The example commands that the tests of the live watch use are kept packed as well. Microsoft Defender had taken the readable test file for a harmful script and removed it from the disk.
- The README and the usage guide say what to do when an antivirus warns, and that the antivirus already on the PC is the one asked about scripts.

## 1.0.1 - 2026-11-26

Windows 11, and directions that fit both Windows 10 and Windows 11.

- Local Security Authority protection is judged by the note Wininit writes in the System log when it starts LSASS as a protected process, which is how Microsoft says to check, and not by the RunAsPPL setting alone. Fresh installations of Windows 11 22H2 and later switch the protection on without the setting, so LazaScope could call it off when it was on. The note is looked for after LSASS's own start, so Fast Startup does not mislead the check. The value 2, which Windows 10 does not act on, no longer counts as on there.
- Memory integrity is judged by Windows' Device Guard report, the one System Information shows, so a protection switched on but waiting for a restart is no longer taken for one at work.
- The vulnerable driver blocklist counts as on where Windows applies it: by default since Windows 11 22H2, and wherever memory integrity runs. Without memory integrity on Windows 10 it counts as off, where it said Not known.
- A protection's details say how LazaScope knows, where its setting alone does not tell, and analyst mode shows the same note.
- Directions to Settings name the pages of both Windows 10 and Windows 11: camera and microphone, device encryption, Windows Update and the name servers (DNS). The directions for Local Security Authority protection and the driver blocklist say that Windows 10 has no switch for them, and what to do there.
- The ransomware advice no longer suggests Windows Backup for a copy on a drive you unplug: Windows Backup copies to OneDrive.
- The README and the usage guide say that, on Windows 11, Smart App Control can refuse to open LazaScope, which is not code-signed.
- WMI answers that are lists of numbers are read.

## 1.0.0 - 2026-11-25

First version.

- An overview page with six lights: Protection, Starts with Windows, Running now, Internet connections, Accounts and remote access, PC health.
- List everything set to start by itself: the registry's Run and RunOnce lists for the PC and the account in both the 64-bit and the 32-bit view, the Startup folders, the start-up tasks of Store apps, scheduled tasks, automatic services and drivers, the sign-in settings, debugger settings and AppInit_DLLs, with Task Manager's on and off switches.
- Follow each start-up command to the file that does the work: the library behind `rundll32` and `svchost`, the script behind PowerShell and `wscript`, the program behind `cmd /c start`.
- List the running programs as a family tree, with path, command line, account, start time and the services inside each.
- List the network connections and the ports programs wait on, each with its program and how far its other end is.
- Read the protection of the PC: antivirus and firewall as Windows Security reports them, Microsoft Defender's settings and exclusions, User Account Control, the last installed update, disk encryption, Secure Boot, Remote Desktop, the Administrators group, the hosts file and remote-control software.
- Say who signed every file, looking both inside the file and in Windows' catalogues and the catalogues of Store apps, with a memory so that hundreds of files take seconds.
- List the extensions added to Chrome, Edge, Firefox, Brave, Vivaldi and Opera: where each came from and what it may do.
- Read a script that starts by itself as text: what it can be seen to do, and how it begins. The script's own lines stay out of saved reports.
- Read Windows' own logs: errors the hardware reported about itself, blue screens with their stop codes, stops without a shutdown, disk faults, cleared logs, and from Microsoft Defender's log what it found, when its real-time protection was switched off, and the exclusions the log shows being added. None of this needs administrator rights.
- Show the far end of a connection by name where Windows remembers the lookup, without making a lookup.
- Show the name servers (DNS) the PC asks and whether each was typed in, and the proxy setting.
- Give every flagged file a SHA-256 fingerprint, and offer to open VirusTotal's page for any listed file's fingerprint in the user's own browser, on a yes.
- Compare a look with a report saved earlier as data: what is new, what is gone and which of fifteen protection settings have changed.
- Watch for a minute, reading the programs and connections once a second, so that what starts and ends again within seconds is still seen.
- Read the start-up lists of the other accounts whose settings are loaded, and say plainly that Windows hides some scheduled tasks from accounts without administrator rights.
- Flag what is worth a look with sixty-one written rules, each with its reason and what to do.
- Ask the installed antivirus about scripts and hidden commands through Windows' AMSI, and decode PowerShell's encoded commands to read them.
- Name the MITRE ATT&CK techniques each finding may be a trace of, and write layers for MITRE's ATT&CK Navigator.
- A search box over every list, and an analyst mode that adds the exact evidence behind each row.
- VirusTotal's verdicts in the window, with a key of the user's own: fingerprints only, at the pace a free key allows, the key sealed for the user's account.
- Cryptocurrency wallets: the wallets found, fake wallet extensions told apart by their numbers, wallet files left where they can be copied, a test for clipboard-stealing malware, and a check of a wallet download against its published fingerprint.
- Find recovery phrases saved in text files and documents, confirmed by BIP 39's check or Electrum's, and say where each is without ever showing the words. Carries BIP 39's English word list (MIT licence).
- A timeline of what happened when, with where downloaded files came from and Windows' records of what ran (UserAssist, and BAM with administrator rights).
- The protections the PC already has and whether each is on, how ready the PC is for ransomware, and which programs used the camera and the microphone.
- A live watch of programs starting, checked against fifteen detections written as code.
- Save a report as one self-contained web page in the window's dark look, as plain text, or as JSON that carries every fact as it was read, with a reference from each finding to the fact it is about. The web page and the text gather the findings about one thing under it, and keep the long lists in the window's order; the web page keeps them closed until opened.
- Say so in words when something could not be read, when a view of a list matches nothing, and when a fault inside LazaScope stopped one part of a look. The rest of the look carries on.
- Show a made-up PC with `--demo`.
- Include a command-line tool, a check that plants twelve harmless items and confirms that eleven are flagged and one is left alone, Windows build and release automation, and tests.
- Read only, and without needing administrator rights. Nothing reaches the internet unless the user asks a file to be looked up on VirusTotal: then its fingerprint is sent, never the file. Only internal/virustotal may reach the network, and a test holds the code to that.
