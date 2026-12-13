"""Read and validate navigation candidates without activating DOM elements."""

from dataclasses import dataclass
import re
from unicodedata import category

from playwright.async_api import Error, Locator, Page

from app.guardrails.scope import is_plain_path

MAX_LINKS_PER_PAGE = 500
MAX_APPROVED_PATHS = 200
MAX_CANDIDATE_LABEL = 120
DOM_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
REVIEW_REASONS = frozenset({
    "a[href]", "area[href]", "button", "input[type=button]", "summary",
    "role=link", "role=button", "role=menuitem", "role=tab", "role=treeitem", "role=option",
    "aria-haspopup", "aria-expanded", "onclick", "tabindex", "data-href", "data-url", "cursor:pointer",
})

REVIEW_ELEMENTS = r"""({origin, limit, labelLimit}) => {
    if (!['text/html', 'application/xhtml+xml'].includes(document.contentType))
        return [performance.timeOrigin, [], false];
    const rows = [];
    const deadline = performance.now() + 350;
    const key = Symbol.for('local-navigation-review');
    const identity = window[key] ??= {nodes: new WeakMap(), next: 0};
    const roles = new Set(['link', 'button', 'menuitem', 'tab', 'treeitem', 'option']);
    const attributes = ['aria-haspopup', 'aria-expanded', 'onclick', 'tabindex', 'data-href', 'data-url'];
    let inspected = 0;
    let truncated = false;
    function visibleArea(element) {
        const images = element.ownerDocument.images;
        const map = '#' + element.parentElement?.name;
        for (let i = 0; i < Math.min(images.length, 100); i++) {
            if (images[i].getAttribute('usemap') === map && images[i].getClientRects().length) return true;
        }
        return false;
    }
    function inspect(root, context, depth, ancestor = null, pointer = false) {
        for (let element = root; element; element = element.nextElementSibling) {
            if (++inspected > 4000 || rows.length >= limit || performance.now() >= deadline || depth > 64) {
                truncated = true;
                return;
            }
            const tag = element.localName;
            const style = element.ownerDocument.defaultView.getComputedStyle(element);
            if (element.hidden || element.hasAttribute('inert') || element.getAttribute('aria-hidden') === 'true'
                || element.getAttribute('aria-disabled') === 'true' || element.matches(':disabled')
                || style.display === 'none' || style.contentVisibility === 'hidden' || style.opacity === '0') continue;
            const reasons = [];
            const anchor = ['a', 'area'].includes(tag) && element.hasAttribute('href');
            if (anchor) reasons.push(tag + '[href]');
            if (['button', 'summary'].includes(tag)) reasons.push(tag);
            if (tag === 'input' && element.type === 'button') reasons.push('input[type=button]');
            for (const role of new Set((element.getAttribute('role') || '').slice(0, 512).split(/\s+/))) {
                if (roles.has(role)) reasons.push('role=' + role);
            }
            for (const attr of attributes) if (element.hasAttribute(attr)) reasons.push(attr);
            const isPointer = style.cursor === 'pointer';
            if (isPointer && (!pointer || reasons.length)) reasons.push('cursor:pointer');
            let href = '';
            let kind = 'interactive';
            let ignored = false;
            if (anchor || reasons.includes('data-href') || reasons.includes('data-url')) {
                try {
                    const raw = anchor ? element.getAttribute('href')
                        : element.getAttribute('data-href') ?? element.getAttribute('data-url');
                    const url = new URL(raw, element.baseURI);
                    ignored = url.origin !== origin || url.href.length > 2048 || url.username || url.password
                        || (anchor && (element.hasAttribute('download') || !['', '_self'].includes(element.target)));
                    href = url.href;
                    kind = url.href.includes('#') ? 'hash_route'
                        : !anchor ? 'data_route' : tag === 'area' ? 'image_map' : 'direct_link';
                } catch { ignored = true; }
            }
            if (tag === 'summary' || reasons.includes('aria-haspopup') || reasons.includes('aria-expanded')) kind = 'submenu';
            const visible = style.visibility === 'visible' && (element.getClientRects().length > 0
                || (tag === 'area' && visibleArea(element)));
            let parent = ancestor;
            if (reasons.length && visible && !ignored && !(ancestor && href && ancestor.href === href)
                && !(ancestor && reasons.every(reason => reason === 'cursor:pointer' || reason === 'tabindex'))) {
                const text = (element.innerText || (tag === 'input' ? element.value : '') || '').trim().slice(0, labelLimit);
                const labelled = (element.getAttribute('aria-labelledby') || '').slice(0, 256).split(/\s+/).slice(0, 8)
                    .map(id => element.getRootNode().getElementById?.(id)?.textContent?.slice(0, labelLimit) || '').join(' ').trim();
                const name = (labelled || element.getAttribute('aria-label') || element.getAttribute('alt')
                    || element.labels?.[0]?.textContent || text || element.getAttribute('title') || '').slice(0, labelLimit);
                if (!identity.nodes.has(element)) identity.nodes.set(element, ++identity.next);
                const eligible = tag === 'a' && kind === 'direct_link' && context === 'document'
                    && !reasons.includes('onclick') && !element.closest('button, [role=button], [onclick]');
                parent = {href};
                const actionable = context === 'document'
                    && !element.closest('form, [contenteditable=true]') && !element.form && !element.isContentEditable
                    && ((tag === 'button' && element.type === 'button')
                        || (tag === 'input' && element.type === 'button')
                        || tag === 'summary' || (tag === 'a' && ['hash_route', 'direct_link'].includes(kind))
                        || (!['a', 'area', 'button', 'input', 'select', 'textarea'].includes(tag)
                            && reasons.some(reason => reason.startsWith('role=') || reason === 'onclick')))
                const actionId = actionable && /^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(element.id) ? element.id : null;
                const role = reasons.find(reason => reason.startsWith('role='))?.slice(5)
                    || (tag === 'a' ? 'link' : ['button', 'input', 'summary'].includes(tag) ? 'button' : '');
                const hints = actionable ? [role, element.getAttribute('data-testid') || '',
                    element.getAttribute('title') || '', tag].map(value => value.slice(0, labelLimit)) : null;
                rows.push([href, text, name, reasons, kind, context, eligible, identity.nodes.get(element), actionId, hints]);
            }
            inspect(element.firstElementChild, context, depth + 1, parent, isPointer);
            if (truncated) return;
            if (element.shadowRoot) inspect(element.shadowRoot.firstElementChild,
                context === 'iframe' ? context : 'shadow_dom', depth + 1, parent, isPointer);
            if (truncated) return;
            if (tag === 'iframe' && visible) {
                try {
                    const doc = element.contentDocument;
                    if (doc && new URL(doc.URL).origin === origin) inspect(doc.documentElement, 'iframe', depth + 1);
                } catch { /* inaccessible frame */ }
            }
            if (truncated) return;
        }
    }
    inspect(document.documentElement, 'document', 0);
    return [performance.timeOrigin, rows, truncated];
}"""

READ_LINKS = """({limit, labelLimit}) => {
    if (!['text/html', 'application/xhtml+xml'].includes(document.contentType)) return null;
    const links = [];
    for (let i = 0; i < Math.min(document.links.length, limit); i++) {
        const link = document.links[i];
        if (link.localName !== 'a' || link.hasAttribute('download')
                || !['', '_self'].includes(link.target) || link.href.length > 2048) {
            links.push(null);
            continue;
        }
        links.push([link.href, (link.innerText || link.getAttribute('aria-label') || '').slice(0, labelLimit)]);
    }
    return links;
}"""


@dataclass(frozen=True)
class DomLink:
    path: str
    label: str


def crawl_path(path: str) -> bool:
    return len(path) <= 1024 and is_plain_path(path)


def _dom_link(row, origin: str) -> DomLink | None:
    if not isinstance(row, list) or len(row) != 2:
        return None
    href, label = row
    if not isinstance(href, str) or not href.startswith(origin + "/"):
        return None
    path = href[len(origin):]
    if not crawl_path(path):
        return None
    if not isinstance(label, str):
        label = ""
    return DomLink(path, clean_label(label))


def clean_label(label: str) -> str:
    return " ".join("".join(" " if char.isspace() else char for char in label[:MAX_CANDIDATE_LABEL]
                            if char.isspace() or not category(char).startswith("C")).split())


async def read_form_controls(page: Page, origin: str) -> list[dict]:
    return await page.evaluate("""origin => {
        if (location.origin !== origin) return [];
        const controls = [];
        const types = ['text','email','password','tel','url','number','date','search',
                       'checkbox','radio','file'];
        const deadline = performance.now() + 100;
        for (let i = 0; i < Math.min(document.forms.length, 20); i++) {
            const elements = document.forms[i].elements;
            for (let j = 0; j < Math.min(elements.length, 60); j++) {
                if (controls.length >= 60 || performance.now() >= deadline) return controls;
                const node = elements[j];
                if (!['input','textarea','select'].includes(node.localName)
                        || ['hidden','button','submit','reset','image'].includes(node.type)
                        || !node.getClientRects().length || node.matches(':disabled')) continue;
                controls.push({form: i + 1, kind: node.localName === 'input'
                    ? (types.includes(node.type) ? node.type : 'other') : node.localName,
                    required: node.required || node.getAttribute('aria-required') === 'true',
                    has_pattern: node.localName === 'input' && node.hasAttribute('pattern')});
            }
        }
        return controls;
    }""", origin)


async def read_review(page: Page, origin: str):
    result = await page.evaluate(
        REVIEW_ELEMENTS, {"origin": origin, "limit": MAX_LINKS_PER_PAGE, "labelLimit": MAX_CANDIDATE_LABEL},
    )
    if (not isinstance(result, list) or len(result) != 3 or type(result[0]) not in (int, float)
            or not isinstance(result[1], list) or type(result[2]) is not bool):
        raise ValueError("invalid DOM review")
    stamp, rows, truncated = result
    accepted = []
    for row in rows[:MAX_LINKS_PER_PAGE]:
        if (not isinstance(row, list) or len(row) != 10
                or not all(isinstance(row[index], str) for index in (0, 1, 2))
                or not isinstance(row[3], list) or len(row[3]) > 64
                or not all(isinstance(reason, str) and reason in REVIEW_REASONS for reason in row[3])
                or row[4] not in ("direct_link", "image_map", "hash_route", "data_route", "interactive", "submenu")
                or row[5] not in ("document", "iframe", "shadow_dom")
                or type(row[6]) is not bool or type(row[7]) is not int
                or (row[8] is not None and (not isinstance(row[8], str) or not DOM_ID.fullmatch(row[8])
                                            or row[5] != "document"))
                or (row[9] is not None and (row[5] != "document" or not isinstance(row[9], list)
                                            or len(row[9]) != 4 or not all(isinstance(x, str) for x in row[9])))):
            raise ValueError("invalid DOM candidate")
        if row[6] and (row[4] != "direct_link" or row[5] != "document" or "a[href]" not in row[3]):
            raise ValueError("invalid approval eligibility")
        accepted.append(row)
    return stamp, accepted, truncated or len(rows) > MAX_LINKS_PER_PAGE


@dataclass(frozen=True)
class ElementLocator:
    strategy: str
    value: str
    role: str = ""

    def resolve(self, page: Page) -> Locator:
        if self.strategy == "role_name":
            return page.get_by_role(self.role, name=self.value, exact=True)
        if self.strategy == "test_id":
            return page.get_by_test_id(self.value)
        if self.strategy == "text_button":
            return page.locator("button").and_(page.get_by_text(self.value, exact=True))
        attribute = "title" if self.strategy == "title" else "id"
        return page.locator(f'[{attribute}="{self.value}"]')


async def identify_element(page: Page, row: list) -> ElementLocator | None:
    if row[9] is None:
        return None
    role, test_id, title, tag = row[9]
    choices = []
    if role in {"link", "button", "menuitem", "tab", "treeitem", "option"} and row[2]:
        choices.append(ElementLocator("role_name", row[2], role))
    if test_id:
        choices.append(ElementLocator("test_id", test_id))
    if DOM_ID.fullmatch(title):
        choices.append(ElementLocator("title", title))
    if tag == "button" and row[1]:
        choices.append(ElementLocator("text_button", row[1]))
    if row[8]:
        choices.append(ElementLocator("dom_id", row[8]))
    for choice in choices:
        locator = choice.resolve(page)
        try:
            if await locator.count() == 1 and await locator.evaluate(
                """(node, key) => node.ownerDocument === document &&
                   window[Symbol.for('local-navigation-review')]?.nodes.get(node) === key""",
                row[7], timeout=250,
            ):
                return choice
        except Error:
            continue
    return None


async def read_links(page: Page, origin: str) -> tuple[DomLink | None, ...] | None:
    rows = await page.evaluate(READ_LINKS, {"limit": MAX_LINKS_PER_PAGE, "labelLimit": MAX_CANDIDATE_LABEL})
    if not isinstance(rows, list):
        return None
    return tuple(_dom_link(row, origin) for row in rows[:MAX_LINKS_PER_PAGE])
