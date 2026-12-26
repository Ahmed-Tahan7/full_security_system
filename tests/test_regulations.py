from app.regulations import split_pages

from .conftest import auth

URL = "/api/v1/regulations"


def pdf(*lines):
    """Smallest possible one-page PDF holding the given lines."""
    text = " T* ".join(f"({x}) Tj" for x in lines)
    stream = f"BT /F1 12 Tf 14 TL 40 700 Td {text} ET"
    objs = ["<</Type/Catalog/Pages 2 0 R>>", "<</Type/Pages/Kids[3 0 R]/Count 1>>",
            "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
            f"<</Length {len(stream)}>>stream\n{stream}\nendstream", "<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"]
    out, offsets = "%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj{o}endobj\n"
    start = len(out)
    out += "xref\n0 6\n0000000000 65535 f \n" + "".join(f"{x:010d} 00000 n \n" for x in offsets)
    return (out + f"trailer<</Size 6/Root 1 0 R>>\nstartxref\n{start}\n%%EOF").encode()


def upload(client, name, data, who="grc"):
    return client.post(f"{URL}/upload", data={"framework": name},
                       files={"file": ("r.pdf", data, "application/pdf")}, headers=auth(who))


def test_split_keeps_pages_and_ignores_wrapped_references():
    got = split_pages(["Article 1\nRecords are kept.\nArticle 6 applies here.", "Article 2: Erasure\nData is erased."])
    assert [(c["number"], c["page"]) for c in got] == [(1, 1), (2, 2)]
    assert "Article 6 applies" in got[0]["text"]


def test_upload_search_and_map(client):
    a = pdf("Article 1", "Customer records must be retained for five years.")
    b = pdf("Article 7", "Customer records must be erased on request.")
    assert upload(client, "CircularA", a).json()["clauses"] == 1
    assert upload(client, "CircularB", b).status_code == 201
    hits = client.get(f"{URL}/search", params={"q": "erased records"}, headers=auth("grc")).json()
    assert hits[0]["framework"] == "CircularB" and hits[0]["page"] == 1
    r = client.post(f"{URL}/CircularA/map/1", params={"target": "CircularB"}, headers=auth("grc"))
    assert r.status_code == 201 and r.json()[0]["relationship_suggested"] == "conflict"


def test_bad_uploads(client):
    assert upload(client, "Bad", b"not a pdf").status_code == 422
    assert upload(client, "Bad", pdf("No headings here")).status_code == 422
    assert upload(client, "Bad", pdf("Article 1"), who="red").status_code == 403
