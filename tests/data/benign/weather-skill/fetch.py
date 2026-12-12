import sys

import requests

city = sys.argv[1]
resp = requests.get("https://wttr.in/" + city, params={"format": "3"}, timeout=10)
print(resp.text)
