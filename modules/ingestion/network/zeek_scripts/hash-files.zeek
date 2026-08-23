##! Enable MD5, SHA1, and SHA256 file hashing for every file Zeek reconstructs.
##!
##! Zeek's bundled policy/frameworks/files/hash-all-files enables only MD5 and
##! SHA1 (verified in zeek 7.0.10), so QAIF loads this instead to also compute
##! SHA256 — the authoritative hash that links a captured file to a sandbox
##! sample and a malware family in the Evidence Map.

@load base/files/hash

event file_new(f: fa_file)
	{
	Files::add_analyzer(f, Files::ANALYZER_MD5);
	Files::add_analyzer(f, Files::ANALYZER_SHA1);
	Files::add_analyzer(f, Files::ANALYZER_SHA256);
	}
