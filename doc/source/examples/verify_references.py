from lxml import etree

import xmlsec

root = etree.parse('sign1-res.xml').getroot()
ds = f'{{{xmlsec.constants.DSigNs}}}'
(signature,) = root.findall(ds + 'Signature')
signed_info = signature.findall(ds + 'SignedInfo')
if len(signed_info) != 1 or len(signed_info[0].findall(ds + 'Reference')) != 1:
    raise ValueError('Expected one SignedInfo with exactly one Reference')

ctx = xmlsec.SignatureContext()
ctx.key = xmlsec.Key.from_file('rsapub.pem', xmlsec.constants.KeyDataFormatPem)
ctx.enabled_reference_uris = xmlsec.constants.TransformUriTypeEmpty
ctx.enable_reference_transform(xmlsec.constants.TransformEnveloped)
# The bundled example uses a legacy SHA-1 digest.
ctx.enable_reference_transform(xmlsec.constants.TransformSha1)

(data,) = ctx.verify_and_get_references(signature)
envelope = etree.fromstring(data)
print(envelope.findtext('{urn:envelope}Data'))
