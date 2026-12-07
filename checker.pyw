"""File-picker interface for the local AI metadata inspector."""
import tkinter as tk
from tkinter import filedialog, ttk
from inspection import inspect_image


def inspect_file(path):
    _, findings, _ = inspect_image(path)
    return [f"{field}: {detail}" for _, field, detail in findings]


def main():
    root = tk.Tk()
    root.title("AI metadata checker")
    root.geometry("590x380")
    panel = ttk.Frame(root, padding=28)
    panel.pack(fill="both", expand=True)
    ttk.Label(panel, text="AI metadata checker", font=("Segoe UI", 20, "bold")).pack(anchor="w")
    ttk.Label(panel, text="Inspect embedded records in PNG, JPEG, WebP, TIFF, GIF or AVIF files.").pack(anchor="w", pady=8)
    output = tk.StringVar(value="Metadata can be edited or removed. Image origin can remain unknown.")
    def choose():
        path = filedialog.askopenfilename(filetypes=[("Images", "*.png *.jpg *.jpeg *.webp *.tif *.tiff *.gif *.avif")])
        if path:
            try:
                _, findings, notes = inspect_image(path)
                lines = [f"{field}: {detail}" for _, field, detail in findings]
                result = "AI metadata found\n" + "\n".join(lines) if lines else "No recognized AI metadata found. Image origin is unknown."
                if notes:
                    result += "\n" + "\n".join(notes)
            except Exception as error:
                result = f"Could not inspect this file. {error}"
            from pathlib import Path
            output.set(Path(path).name + "\n\n" + result)
    ttk.Button(panel, text="Choose image…", command=choose).pack(anchor="w", pady=14)
    ttk.Label(panel, textvariable=output, wraplength=520, justify="left").pack(anchor="w")
    root.mainloop()

if __name__ == "__main__":
    main()
