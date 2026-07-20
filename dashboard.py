from flask import Flask, render_template, jsonify
from flask_cors import CORS
import pandas as pd
import os

app = Flask(__name__)
CORS(app)

CSV_FILE = "detections.csv"


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/data")
def get_data():

    if not os.path.exists(CSV_FILE):
        return jsonify({
            "total": 0,
            "normal": 0,
            "attack": 0,
            "ipv4": 0,
            "ipv6": 0,
            "top_ips": {},
            "recent": []
        })

    df = pd.read_csv(
        CSV_FILE,
        on_bad_lines="skip"
    )

    if df.empty:
        return jsonify({
            "total": 0,
            "normal": 0,
            "attack": 0,
            "ipv4": 0,
            "ipv6": 0,
            "top_ips": {},
            "recent": []
        })

    # Total packets
    total = len(df)

    # Normal vs Attack
    normal = df["Prediction"].astype(str).str.upper().eq("BENIGN").sum()
    attack = total - normal

    # IPv4 / IPv6 Counts
    ipv4 = 0
    ipv6 = 0

    if "IP Version" in df.columns:
        ipv4 = (df["IP Version"] == "IPv4").sum()
        ipv6 = (df["IP Version"] == "IPv6").sum()

    # Top Source IPs
    top_ips = (
        df["Source IP"]
        .value_counts()
        .head(5)
        .to_dict()
    )

    # Recent detections
    recent = []

    for _, row in df.tail(10).iterrows():

        recent.append({

            "time": "-",

            "ip_version": row.get("IP Version", "IPv4"),

            "source": row["Source IP"],

            "destination": row["Destination IP"],

            "prediction": row["Prediction"]

        })

    return jsonify({

        "total": int(total),

        "normal": int(normal),

        "attack": int(attack),

        "ipv4": int(ipv4),

        "ipv6": int(ipv6),

        "top_ips": top_ips,

        "recent": recent

    })


if __name__ == "__main__":
    app.run(debug=True)