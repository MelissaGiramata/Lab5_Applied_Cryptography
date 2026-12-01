"""Start the exchange window (Parts A2 and B): load the CA file, check p, open the window.

Run from anywhere:  python client/app/exchange_main.py
This program never talks to the server.
"""

import os
import sys
import tkinter as tk
from tkinter import messagebox

import ca_info
from errors import ClientError
from exchange_gui import ExchangeApp

CA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "Pre_installed_CA_information.txt")


def main():
    try:
        info = ca_info.load_ca_info(CA_FILE)
        ca_info.check_p_for_groups(info.p)
    except ClientError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Cannot start", str(exc))
        root.destroy()
        return 1
    root = tk.Tk()
    ExchangeApp(root, info)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
