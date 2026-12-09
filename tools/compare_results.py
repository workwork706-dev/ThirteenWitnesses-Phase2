import json
a = json.load(open("outputs/results.json")); b = json.load(open("outputs_p2a/results.json"))
def walk(x, y, pre=""):
    if isinstance(x, dict):
        for k in x:
            if k in y: walk(x[k], y[k], pre + "/" + str(k))
    elif isinstance(x, (int, float)) and isinstance(y, (int, float)) and not isinstance(x, bool):
        if abs(x - y) > 0.004 * max(1, abs(x)):
            print(f"{pre:<62} {x:>10.4f} -> {y:>10.4f}")
walk(a, b)
