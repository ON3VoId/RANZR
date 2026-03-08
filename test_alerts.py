import sys
import os

from reporting.voice_alert import generate_voice_alert
from reporting.mobile_alert import send_mobile_alert

def main():
    print("Testing Mobile Alert (Twilio)...")
    try:
        success = send_mobile_alert("TEST RANZR ALERT")
        if not success:
            print(" -> send_mobile_alert returned False.")
    except Exception as e:
        print(f" -> Twilio Exception: {e}")

    print("\nTesting Voice Alert (ElevenLabs)...")
    try:
        generate_voice_alert("Test alert from RANZR system.")
        print(" -> Voice alert successful.")
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f" -> ElevenLabs Exception: {e}")

if __name__ == "__main__":
    import pprint
    from config import settings
    print("Settings loaded:")
    pprint.pprint(settings)
    main()
