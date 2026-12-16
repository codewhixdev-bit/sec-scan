from xml.sax.saxutils import escape


def get_letter_grade(score: int | float) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def render_security_badge_svg(
    domain: str,
    score: int | float | None = None,
    *,
    unscanned: bool = False,
) -> str:
    """
    Render a crisp monochrome/terminal-styled SVG security badge:
    e.g. 'SEC//SCAN | A 92/100' or 'SEC//SCAN | UNSCANNED'.
    """
    if unscanned or score is None:
        right_text = "UNSCANNED"
        accent_color = "#8b9b8f"
        badge_bg = "#131c15"
    else:
        numeric = int(round(score))
        grade = get_letter_grade(numeric)
        right_text = f"{grade} {numeric}/100"
        if numeric >= 85:
            accent_color = "#39ff88"
            badge_bg = "#0d1f14"
        elif numeric >= 60:
            accent_color = "#ffb020"
            badge_bg = "#1e170a"
        else:
            accent_color = "#ff5a5a"
            badge_bg = "#220e0e"

    left_text = "SEC//SCAN"
    left_width = 92
    right_width = max(84, len(right_text) * 8 + 22)
    total_width = left_width + right_width
    height = 24

    safe_right = escape(right_text)
    safe_title = escape(f"SEC//SCAN {domain}: {right_text}")

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="{height}" '
        f'viewBox="0 0 {total_width} {height}" role="img" aria-label="{safe_title}">'
        f"<title>{safe_title}</title>"
        f'<rect x="0.5" y="0.5" width="{total_width - 1}" height="{height - 1}" '
        f'rx="3" fill="#070b08" stroke="#26352a"/>'
        f'<rect x="1" y="1" width="{left_width - 1}" height="{height - 2}" '
        f'rx="2" fill="#0f1711"/>'
        f'<rect x="{left_width}" y="1" width="{right_width - 1}" height="{height - 2}" '
        f'rx="2" fill="{badge_bg}"/>'
        f'<line x1="{left_width}" y1="1" x2="{left_width}" y2="{height - 1}" stroke="#26352a"/>'
        f'<circle cx="12" cy="12" r="3" fill="#39ff88"/>'
        f'<text x="22" y="15.5" fill="#e4eee6" font-family="\'Courier New\', monospace" '
        f'font-size="10.5" font-weight="700" letter-spacing="0.8">{left_text}</text>'
        f'<text x="{left_width + right_width / 2}" y="15.5" text-anchor="middle" '
        f'fill="{accent_color}" font-family="\'Courier New\', monospace" '
        f'font-size="10.5" font-weight="700" letter-spacing="0.6">{safe_right}</text>'
        f"</svg>"
    )
