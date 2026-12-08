# Brute-Force Login Monitor

I started with a Flask login page, a SQLite database, and a rule for spotting repeated failed logins from one IP. I used AI to help expand the prototype so the same rule could also read authentication logs. [First version](https://github.com/asmithprabhav-commits/bRUTE-FORCE-/tree/dd03246bdde6e470e9b35f35919001097e7bc020/BRUTE%20FORCE%20DETECTOR)

When a file is replayed, lines can be read a fraction of a second apart even if the login attempts happened minutes apart. The monitor uses the timestamp in each log entry so replaying a file doesn't turn unrelated failures into a burst.

![Dashboard showing a sample alert](docs/screenshots/dashboard.png)

## Try a sample log

From the repo folder, use Python 3.10 or newer.

```sh
cd monitor
python -m pip install -r requirements.txt
python ingest.py --file sample_logs/ssh_auth.log --format ssh
```

On a fresh database, the SSH sample raises one alert. The sample uses reserved documentation addresses. You can also replay `sample_logs/app.log` with `--format app`. Pass `--follow` to watch a log you have permission to read as new lines arrive.

## Open the dashboard

Set `BFD_ADMIN_PASSWORD` in the shell where you start the app, then run `python app.py` from the `monitor` folder. Open the [local dashboard](http://127.0.0.1:5000/dashboard) and sign in as `admin-panel` unless you've set `BFD_ADMIN_USER`.

The dashboard shows recent logins and alerts and has a CSV export. By default the rule looks for five failures from one IP within a minute. Replaying an SSH log records alerts. Blocking is local to the Flask app.

See the [settings example](.env.example) for the threshold, time window, database location, webhook, and JSON logging options. The app reads these settings from the environment. See the [security notes](SECURITY.md) before running it beyond your own machine.

## Limits and tests

The rule looks at one source IP at a time. SQLite and the single dashboard account are suited to a small local setup.

From the `monitor` folder, run `python -m unittest discover -s tests -v` to check the login flow, log parsing, replay timing, and alerts. [Changelog](CHANGELOG.md)
