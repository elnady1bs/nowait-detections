# Hunt: From One Maintainer to Production

**Which versions that we built with do not exist in the source of their own project?**

1. Make the rows with catch/windows.py, or run the query. One row for each release, with the builds and the images behind it.
2. Take the versions without a tag in the source.
3. For each one that reached a build, open the archive and read what is new.

**Normal:** A tag for each version. A maintainer who travels.

**Strange:** A version that only the registry knows. Two releases in one night.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 058 your-log.jsonl`
