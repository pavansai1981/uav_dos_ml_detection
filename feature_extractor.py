class FeatureExtractor:

    @staticmethod
    def extract(flow):
        """
        Extract the 5 machine learning features from a network flow.
        Works for both IPv4 and IPv6 because it uses flow statistics
        rather than IP-specific fields.
        """

        # Calculate flow duration (seconds)
        duration = flow["last_seen"] - flow["start_time"]

        # Avoid division by zero
        if duration <= 0:
            duration = 0.001

        # Convert duration to milliseconds
        duration_ms = duration * 1000

        # Total packets in the flow
        total_packets = (
            flow["fwd_packets"] +
            flow["bwd_packets"]
        )

        # Bytes per second
        bytes_per_sec = flow["bytes"] / duration

        # Packets per second
        packets_per_sec = total_packets / duration

        # Feature dictionary
        features = {

            "Flow Duration": duration_ms,

            "Total Fwd Packets": flow["fwd_packets"],

            "Total Backward Packets": flow["bwd_packets"],

            "Flow Bytes/s": bytes_per_sec,

            "Flow Packets/s": packets_per_sec

        }

        return features