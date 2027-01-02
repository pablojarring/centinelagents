# Always up to date

Before each audit, Centinel downloads what changed since the last time from two public sources:

| Source | What it gives |
|---|---|
| [OSV](https://osv.dev), from Google | Vulnerabilities and malicious packages of PyPI, npm, Go, Maven, crates.io, Packagist, RubyGems, NuGet and GitHub Actions. It includes the advisories of GitHub, PyPA, Go and Rust |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), from the United States government | Vulnerabilities that are being used in real attacks |

- **It is used twice.** The exact versions in your lock files are compared with the lists. And the agents that read your code are told which weaknesses are being exploited and what was just published about the packages you use, so they look for the same mistake in *your* code. For a serious one, an investigator checks if your code really uses the vulnerable part.
- **Your list of packages stays with you.** The whole list of vulnerabilities is downloaded and compared on your machine. One thing does go out: the CVE numbers that were found, without package or project names, are sent to [FIRST](https://www.first.org/epss/) to ask how likely each one is to be exploited. `--offline` avoids it.
- **It is fast.** The first time it downloads the list of each ecosystem (from less than 1 MB to 226 MB, npm). Then only the changes, at most once per hour: about 270 records and two seconds for three days of npm.
- **It says how old its data is.** The report has the date of each list. Without network it uses the last copy and warns you, and a list that could never be downloaded is reported as not checked, not as clean.
- **New vulnerabilities reopen old reviews.** `centinel fleet` reviews a project again, even without changes in its code, when something new affects its packages.

We compared it with [Google's own scanner](https://github.com/google/osv-scanner) on the dependency files of 16 open-source projects, with 7,116 packages. Of the 2,709 records that Google's finds, Centinel found all except 7, which belong to local packages of those projects that it leaves out on purpose.

In a network without internet, serve a copy of both sources and set `CENTINEL_OSV_URL` and `CENTINEL_KEV_URL`.
