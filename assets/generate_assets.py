"""Automated Visual Asset Generator for AegisGate.
Renders high-resolution macOS terminal screenshots and animated GIFs using Pillow.
"""

from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ASSETS_DIR = Path(__file__).parent
OUTPUT_PNG = ASSETS_DIR / "demo_run.png"
OUTPUT_GIF = ASSETS_DIR / "demo.gif"

FONT_PATH = "/System/Library/Fonts/Menlo.ttc"
FONT_SIZE = 15
LINE_HEIGHT = 22
TITLE_BAR_HEIGHT = 44
PADDING_X = 24
PADDING_Y = 16

# Color Palette (GitHub Dark Mode / Modern macOS terminal)
COLOR_BG = (13, 17, 23)           # #0D1117
COLOR_TITLE_BAR = (22, 27, 34)    # #161B22
COLOR_BORDER = (48, 54, 61)       # #30363D
COLOR_TEXT_DEFAULT = (201, 209, 217)  # #C9D1D9
COLOR_MUTED = (139, 148, 158)     # #8B949E
COLOR_PROMPT = (88, 166, 255)     # #58A6FF
COLOR_ACCENT = (126, 231, 135)    # #7EE787
COLOR_WARN = (210, 153, 34)       # #D29922
COLOR_DIFF_REMOVE = (255, 123, 114) # #FF7B72
COLOR_DIFF_ADD = (126, 231, 135)    # #7EE787
COLOR_DIFF_HUNK = (121, 192, 255)   # #79C0FF

# Window Controls
BTN_RED = (255, 95, 86)
BTN_YELLOW = (255, 189, 46)
BTN_GREEN = (39, 201, 63)

RAW_TERMINAL_LINES = [
    ("$ aegisgate heal demo/sample_payload.py --dry-run", COLOR_PROMPT, True),
    ("", COLOR_TEXT_DEFAULT, False),
    ("=" * 72, COLOR_MUTED, False),
    (">> AEGISGATE AUTONOMOUS HEALING AGENT", COLOR_ACCENT, True),
    ("=" * 72, COLOR_MUTED, False),
    ("Found 7 credential(s) across 1 file(s).", COLOR_TEXT_DEFAULT, True),
    ("", COLOR_TEXT_DEFAULT, False),
    ("  • demo/sample_payload.py:19 -> Extract to OPENAI_API_KEY", COLOR_WARN, False),
    ("    Code replacement: os.getenv(\"OPENAI_API_KEY\", \"\")", COLOR_MUTED, False),
    ("  • demo/sample_payload.py:27 -> Extract to DATABASE_CLIENT_SECRET", COLOR_WARN, False),
    ("    Code replacement: os.getenv(\"DATABASE_CLIENT_SECRET\", \"\")", COLOR_MUTED, False),
    ("  • demo/sample_payload.py:34 -> Extract to API_KEY", COLOR_WARN, False),
    ("    Code replacement: os.getenv(\"API_KEY\", \"\")", COLOR_MUTED, False),
    ("  • demo/sample_payload.py:20 -> Extract to AWS_ACCESS_KEY_ID", COLOR_WARN, False),
    ("    Code replacement: os.getenv(\"AWS_ACCESS_KEY_ID\", \"\")", COLOR_MUTED, False),
    ("  • demo/sample_payload.py:21 -> Extract to GITHUB_TOKEN", COLOR_WARN, False),
    ("    Code replacement: os.getenv(\"GITHUB_TOKEN\", \"\")", COLOR_MUTED, False),
    ("  • demo/sample_payload.py:24 -> Extract to AUTH_BEARER_TOKEN", COLOR_WARN, False),
    ("    Code replacement: \"Bearer \" + os.getenv(\"AUTH_BEARER_TOKEN\", \"\")", COLOR_MUTED, False),
    ("", COLOR_TEXT_DEFAULT, False),
    ("--- Dry Run: Proposed Unified Diffs ---", COLOR_PROMPT, True),
    ("@@ -18,10 +18,10 @@", COLOR_DIFF_HUNK, False),
    ("-OPENAI_API_KEY = \"sk-proj-aB8dK29fL01mN34pQ67rS89tU12vW34xY56zA1\"", COLOR_DIFF_REMOVE, False),
    ("-AWS_ACCESS_KEY_ID = \"AKIAIOSFODNN7EXAMPLE\"", COLOR_DIFF_REMOVE, False),
    ("-GITHUB_TOKEN = \"ghp_111122223333444455556666777788889999\"", COLOR_DIFF_REMOVE, False),
    ("+OPENAI_API_KEY = os.getenv(\"OPENAI_API_KEY\", \"\")", COLOR_DIFF_ADD, False),
    ("+AWS_ACCESS_KEY_ID = os.getenv(\"AWS_ACCESS_KEY_ID\", \"\")", COLOR_DIFF_ADD, False),
    ("+GITHUB_TOKEN = os.getenv(\"GITHUB_TOKEN\", \"\")", COLOR_DIFF_ADD, False),
    (" ", COLOR_TEXT_DEFAULT, False),
    ("-AUTHORIZATION_HEADER = \"Bearer eyJhbGciOiJIUzI1Ni...\"", COLOR_DIFF_REMOVE, False),
    ("+AUTHORIZATION_HEADER = \"Bearer \" + os.getenv(\"AUTH_BEARER_TOKEN\", \"\")", COLOR_DIFF_ADD, False),
    ("", COLOR_TEXT_DEFAULT, False),
    ("[Dry Run] 7 secrets ready for .env extraction. 0 files modified on disk.", COLOR_ACCENT, True),
]


def render_terminal_frame(lines_subset, width=1020, cursor=False):
    """Renders a single terminal window image given a subset of lines."""
    total_lines = max(len(lines_subset), 1)
    height = TITLE_BAR_HEIGHT + PADDING_Y * 2 + (len(RAW_TERMINAL_LINES) * LINE_HEIGHT)

    img = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Rounded window background
    draw.rounded_rectangle(
        [(0, 0), (width - 1, height - 1)],
        radius=12,
        fill=COLOR_BG,
        outline=COLOR_BORDER,
        width=1,
    )

    # Title bar background
    draw.rounded_rectangle(
        [(0, 0), (width - 1, TITLE_BAR_HEIGHT)],
        radius=12,
        fill=COLOR_TITLE_BAR,
    )
    # Fill lower part of title bar to maintain flat bottom
    draw.rectangle([(0, TITLE_BAR_HEIGHT - 12), (width - 1, TITLE_BAR_HEIGHT)], fill=COLOR_TITLE_BAR)
    draw.line([(0, TITLE_BAR_HEIGHT), (width - 1, TITLE_BAR_HEIGHT)], fill=COLOR_BORDER, width=1)

    # Traffic light buttons
    btn_y = TITLE_BAR_HEIGHT // 2
    btn_r = 6
    draw.ellipse([(18 - btn_r, btn_y - btn_r), (18 + btn_r, btn_y + btn_r)], fill=BTN_RED)
    draw.ellipse([(38 - btn_r, btn_y - btn_r), (38 + btn_r, btn_y + btn_r)], fill=BTN_YELLOW)
    draw.ellipse([(58 - btn_r, btn_y - btn_r), (58 + btn_r, btn_y + btn_r)], fill=BTN_GREEN)

    # Font setup
    try:
        font = ImageFont.truetype(FONT_PATH, FONT_SIZE)
        font_bold = ImageFont.truetype(FONT_PATH, FONT_SIZE)
        font_title = ImageFont.truetype(FONT_PATH, 13)
    except Exception:
        font = ImageFont.load_default()
        font_bold = font
        font_title = font

    # Title text
    title = "aegisgate — zsh — 110x32"
    bbox = draw.textbbox((0, 0), title, font=font_title)
    t_w = bbox[2] - bbox[0]
    draw.text(((width - t_w) // 2, 14), title, fill=COLOR_MUTED, font=font_title)

    # Draw lines
    y = TITLE_BAR_HEIGHT + PADDING_Y
    for text, color, is_bold in lines_subset:
        f = font_bold if is_bold else font
        draw.text((PADDING_X, y), text, fill=color, font=f)
        y += LINE_HEIGHT

    # Optional blinking cursor
    if cursor and lines_subset:
        last_text, _, _ = lines_subset[-1]
        bbox = draw.textbbox((0, 0), last_text, font=font)
        cx = PADDING_X + (bbox[2] - bbox[0]) + 4
        cy = y - LINE_HEIGHT + 3
        draw.rectangle([(cx, cy), (cx + 8, cy + FONT_SIZE)], fill=COLOR_PROMPT)

    return img.convert("RGB")


def generate_png():
    """Generates the static high-resolution terminal screenshot."""
    print("Generating demo_run.png...")
    img = render_terminal_frame(RAW_TERMINAL_LINES, cursor=False)
    img.save(OUTPUT_PNG, "PNG", optimize=True)
    print(f"Saved: {OUTPUT_PNG} ({OUTPUT_PNG.stat().st_size} bytes)")


def generate_gif():
    """Generates an animated GIF stepping through detection and AST healing."""
    print("Generating demo.gif...")
    frames = []
    durations = []

    # 1. Typing command animation
    cmd = "$ aegisgate heal demo/sample_payload.py --dry-run"
    prefixes = [
        cmd[:12],
        cmd[:20],
        cmd[:32],
        cmd,
    ]
    for p in prefixes:
        frame = render_terminal_frame([(p, COLOR_PROMPT, True)], cursor=True)
        frames.append(frame)
        durations.append(280)

    # Pause after typing
    frame_ready = render_terminal_frame([(cmd, COLOR_PROMPT, True)], cursor=False)
    frames.append(frame_ready)
    durations.append(400)

    # 2. Output revealing steps
    steps = [
        2,   # empty line
        5,   # Banner
        7,   # Found 7 credentials
        10,  # First 2 secrets
        13,  # Next secrets
        17,  # All secrets listed
        20,  # Header before diff
        24,  # First diff lines
        28,  # Full diff
        len(RAW_TERMINAL_LINES), # Complete output
    ]

    for step in steps:
        lines = RAW_TERMINAL_LINES[:step]
        frame = render_terminal_frame(lines, cursor=False)
        frames.append(frame)
        durations.append(350 if step < len(RAW_TERMINAL_LINES) else 2500)

    # Save animated GIF
    frames[0].save(
        OUTPUT_GIF,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    print(f"Saved: {OUTPUT_GIF} ({OUTPUT_GIF.stat().st_size} bytes, {len(frames)} frames)")


def main():
    generate_png()
    generate_gif()


if __name__ == "__main__":
    main()
