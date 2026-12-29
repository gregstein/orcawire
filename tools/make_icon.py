"""Makes every OrcaWire icon from the logo: the app and tray icons, and the pictures the window draws.
usage: make_icon.py <logo.png> <assets folder> [contact sheet.png]"""
import os, sys
from PIL import Image, ImageChops, ImageDraw, ImageEnhance, ImageFilter

RED, AMBER, GREY = "#E5484D", "#F2B33D", "#97A1AB"
SIZES = [16, 20, 24, 32, 40, 48, 64, 256]
STATES = {"orcawire": None, "orcawire-waiting": AMBER, "orcawire-block": RED, "orcawire-stopped": GREY, "orcawire-off": GREY}

logo = Image.open(sys.argv[1]).convert("RGBA")
# The file has stray, nearly invisible pixels out to its edges; they would shrink the drawing.
# The orca is wider than tall. Turned this far it fills a square best: 20% larger than level, nothing cut.
TILT = 17
level = logo
around = Image.new("RGBA", (logo.width * 2, logo.height * 2))
around.paste(logo, (logo.width // 2, logo.height // 2))
logo = around.convert("RGBa").rotate(TILT, Image.BICUBIC).convert("RGBA")
solid = logo.getchannel("A").point(lambda a: 255 if a > 40 else 0)
logo = logo.crop(solid.getbbox())
side = max(logo.size)
square = Image.new("RGBA", (side, side))
square.paste(logo, ((side - logo.width) // 2, (side - logo.height) // 2))

def at(n):
    # Resized with premultiplied alpha, so the transparent white around it leaves no pale fringe.
    # In the tray's sizes the faint tips may run over the edge by less than a pixel, for a larger body.
    cut = side * 0.025 if n <= 24 else 0
    im = square.convert("RGBa").resize((n, n), Image.LANCZOS, box=(cut, cut, side - cut, side - cut)).convert("RGBA")
    if n <= 32:  # The thin lines average out at these sizes: give the shape back its contrast.
        a = im.getchannel("A").point(lambda v: min(255, int(v * 1.25)))
        rgb = ImageEnhance.Color(ImageEnhance.Brightness(im.convert("RGB")).enhance(1.12)).enhance(1.15).filter(ImageFilter.UnsharpMask(0.6, 90, 0))
        im = Image.merge("RGBA", (*rgb.split(), a))
    return im

def icon(n, name):
    im, mark = at(n), STATES[name]
    if name in ("orcawire-stopped", "orcawire-off"):
        grey = im.convert("L").convert("RGB")
        im = Image.merge("RGBA", (*grey.split(), im.getchannel("A")))
    if mark and name != "orcawire-stopped":
        # A badge with its own shape (dot: waiting, bar: block all, slash: off), in a gap cut out of the drawing.
        k = 8
        gap, big = Image.new("L", (n * k, n * k)), Image.new("RGBA", (n * k, n * k))
        g, d, u = ImageDraw.Draw(gap), ImageDraw.Draw(big), n * k / 16
        if name == "orcawire-waiting":
            g.ellipse([8.5 * u, 8.5 * u, 16 * u, 16 * u], fill=255); d.ellipse([9.8 * u, 9.8 * u, 15.6 * u, 15.6 * u], fill=mark)
        elif name == "orcawire-block":
            g.rectangle([7.5 * u, 10 * u, 16 * u, 16 * u], fill=255); d.rectangle([8.5 * u, 11.3 * u, 15.8 * u, 15 * u], fill=mark)
        else:
            g.line([2 * u, 2 * u, 15 * u, 15 * u], fill=255, width=int(3 * u)); d.line([2.5 * u, 2.5 * u, 14.5 * u, 14.5 * u], fill=mark, width=int(1.3 * u))
        keep = gap.resize((n, n), Image.LANCZOS).point(lambda v: 255 - v)
        im.putalpha(ImageChops.multiply(im.getchannel("A"), keep))
        im.alpha_composite(big.resize((n, n), Image.LANCZOS))
    return im

out = sys.argv[2]
for name in STATES:
    ims = [icon(n, name) for n in SIZES]
    ims[-1].save(os.path.join(out, name + ".ico"), sizes=[(n, n) for n in SIZES], append_images=ims[:-1])
# Drawn at up to 40 and 96 units; twice and more that for scaled screens.
at(96).save(os.path.join(out, "mark-small.png"), optimize=True)
at(256).save(os.path.join(out, "mark.png"), optimize=True)
# Level, for the setup page: drawn 150 wide, with room for scaled screens.
wide = level.crop(level.getchannel("A").point(lambda a: 255 if a > 40 else 0).getbbox())
wide.convert("RGBa").resize((450, round(450 * wide.height / wide.width)), Image.LANCZOS).convert("RGBA").save(os.path.join(out, "orca.png"), optimize=True)
if len(sys.argv) > 3:
    sheet = Image.new("RGB", (len(STATES) * 180, 420))
    d = ImageDraw.Draw(sheet)
    for row, ground in enumerate(("#DDE1E6", "#15191D")):
        d.rectangle([0, row * 210, sheet.width, row * 210 + 210], fill=ground)
        for i, name in enumerate(STATES):
            sheet.paste(icon(128, name), (i * 180 + 10, row * 210 + 8), icon(128, name))
            for x, n in ((10, 16), (32, 20), (60, 24), (92, 32), (130, 40)):
                sheet.paste(icon(n, name), (i * 180 + x, row * 210 + 158), icon(n, name))
    sheet.save(sys.argv[3])
