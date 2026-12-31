"""Evidence as it appears in the PDF: the picture or the text, and its hash."""
import io
import logging
from xml.sax.saxutils import escape

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import Image, KeepTogether, Paragraph, Preformatted

logger = logging.getLogger(__name__)

MAX_WIDTH, MAX_HEIGHT = 165 * mm, 110 * mm
MAX_PIXELS = 50_000_000
TEXT_TYPES = ('.txt', '.log', '.json', '.csv', '.md')
MAX_LINES, LINE_WIDTH = 40, 95


def _picture(evidence):
    """Scaled down for print, so 30 screenshots do not make a 200 MB report."""
    with evidence.file.open('rb') as handle, PILImage.open(handle) as source:
        if source.width * source.height > MAX_PIXELS:
            return None
        source.thumbnail((1600, 1600))
        flat = PILImage.new('RGB', source.size, 'white')
        rgba = source.convert('RGBA')
        flat.paste(rgba, mask=rgba.getchannel('A'))
    buffer = io.BytesIO()
    flat.save(buffer, 'JPEG', quality=85)
    buffer.seek(0)
    # 144 dpi at most: a small screenshot must not be blown up.
    ratio = min(MAX_WIDTH / flat.width, MAX_HEIGHT / flat.height, 0.5)
    image = Image(buffer, width=flat.width * ratio, height=flat.height * ratio)
    image.hAlign = 'LEFT'
    return image


def _excerpt(text, style):
    lines = []
    for line in text.replace('\r', '').replace('\t', '    ').splitlines():
        # Break long lines instead of letting them run off the page.
        lines += [line[i:i + LINE_WIDTH] for i in range(0, max(len(line), 1), LINE_WIDTH)]
        if len(lines) > MAX_LINES:
            lines = lines[:MAX_LINES] + ['[shortened, see the original file]']
            break
    return Preformatted('\n'.join(lines), style)


def evidence_flowables(finding, styles):
    items = list(finding.evidence.order_by('uploaded_at'))
    if not items:
        return []
    small = ParagraphStyle('EvidenceSmall', parent=styles['BodyText2'], fontSize=8, leading=11,
                           textColor=colors.HexColor('#555555'), spaceAfter=8)
    code = ParagraphStyle('EvidenceCode', parent=styles['BodyText2'], fontName='Courier', fontSize=7.5, leading=9.5,
                          backColor=colors.HexColor('#f5f5f5'), borderPadding=4, spaceBefore=4, spaceAfter=8)
    flowables = [Paragraph('<b>Evidence</b>', styles['BodyText2'])]
    for number, evidence in enumerate(items, 1):
        name = evidence.file.name.rsplit('/', 1)[-1]
        block = [Paragraph(f'{number}. {escape(evidence.caption or name)}', styles['BodyText2'])]
        integrity = evidence.integrity
        note = f'{escape(name)}, added {evidence.uploaded_at:%Y-%m-%d}'
        if evidence.sha256:
            note += f'<br/>SHA-256 {evidence.sha256}'
        if integrity in ('changed', 'missing'):
            # Never present a file that is not the one that was reviewed.
            reason = 'The stored file no longer matches this hash' if integrity == 'changed' else 'The stored file is missing'
            note += f'<br/><font color="#C0392B">{reason}, so it is not shown.</font>'
        else:
            try:
                if evidence.is_image:
                    picture = _picture(evidence)
                    if picture:
                        block.append(picture)
                elif name.lower().endswith(TEXT_TYPES):
                    with evidence.file.open('rb') as handle:
                        block.append(_excerpt(handle.read(20_000).decode('utf-8', errors='replace'), code))
            except (OSError, ValueError, SyntaxError, PILImage.DecompressionBombError):
                logger.warning('Evidence %s could not be drawn in the report', evidence.pk)
        block.append(Paragraph(note, small))
        flowables.append(KeepTogether(block))
        if evidence.request_response:
            flowables.append(_excerpt(evidence.request_response, code))
    return flowables
