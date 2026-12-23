// Signed SAML fixtures: one keypair acts as "the IdP".
import { DOMParser, XMLSerializer } from "@xmldom/xmldom";
import { SignedXml, Application } from "xmldsigjs";
import * as x509 from "@peculiar/x509";

// In StarlingMonkey (production) DOMParser/XMLSerializer are globals and
// xml-core uses them directly. Under Node they are absent, so register them as
// globals here — this hits xml-core's same global-first path used in prod and
// avoids wiring its transitive setNodeDependencies/xpath plumbing.
(globalThis as unknown as { DOMParser?: unknown }).DOMParser ??= DOMParser;
(globalThis as unknown as { XMLSerializer?: unknown }).XMLSerializer ??=
  XMLSerializer;

// xmldsigjs does not auto-init a crypto engine under Node (it detects "node
// plugin" and skips); @peculiar/x509 needs one too. Wire WebCrypto explicitly.
Application.setEngine("node", globalThis.crypto);
x509.cryptoProvider.set(globalThis.crypto);

export const SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
export const SIGN_ALG = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;
export const KEYGEN_ALG = {
  name: "RSASSA-PKCS1-v1_5",
  hash: "SHA-256",
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
} as const;

export const IDP_ENTITY_ID = "https://idp.example.com/metadata";
export const SP_ENTITY_ID = "https://sp.example.com/saml";
export const LEGIT_NAME_ID = "alice@example.com";
export const ASSERTION_ID = "_assertion-1";

// One keypair + self-signed cert acts as "the IdP". A second, unrelated cert is
// used to prove signature verification rejects the wrong key.
export const idpKeys = await globalThis.crypto.subtle.generateKey(KEYGEN_ALG, true, [
  "sign",
  "verify",
]);
export const idpCert = await selfSignedPem(idpKeys);

export const otherKeys = await globalThis.crypto.subtle.generateKey(KEYGEN_ALG, true, [
  "sign",
  "verify",
]);
export const otherCert = await selfSignedPem(otherKeys);

export async function selfSignedPem(keys: CryptoKeyPair): Promise<string> {
  const cert = await x509.X509CertificateGenerator.createSelfSigned(
    {
      serialNumber: "01",
      name: "CN=Test IdP",
      notBefore: new Date("2020-01-01T00:00:00Z"),
      notAfter: new Date("2100-01-01T00:00:00Z"),
      signingAlgorithm: SIGN_ALG,
      keys,
    },
    globalThis.crypto,
  );
  return cert.toString("pem");
}

export interface AssertionOpts {
  nameId?: string;
  assertionId?: string;
  audience?: string;
  notBefore?: string;
  notOnOrAfter?: string;
  inResponseTo?: string;
}

export function assertionXml(o: AssertionOpts = {}): string {
  const nameId = o.nameId ?? LEGIT_NAME_ID;
  const id = o.assertionId ?? ASSERTION_ID;
  const audience = o.audience ?? SP_ENTITY_ID;
  const notBefore = o.notBefore ?? "2020-01-01T00:00:00Z";
  const notOnOrAfter = o.notOnOrAfter ?? "2099-01-01T00:00:00Z";
  const irt = o.inResponseTo ? ` InResponseTo="${o.inResponseTo}"` : "";
  return `<saml:Assertion xmlns:saml="${SAML}" ID="${id}" Version="2.0" IssueInstant="2020-01-01T00:00:00Z">` +
    `<saml:Issuer>${IDP_ENTITY_ID}</saml:Issuer>` +
    `<saml:Subject><saml:NameID>${nameId}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
    `<saml:SubjectConfirmationData${irt} NotOnOrAfter="${notOnOrAfter}"/></saml:SubjectConfirmation></saml:Subject>` +
    `<saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}">` +
    `<saml:AudienceRestriction><saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
    `<saml:AttributeStatement>` +
    `<saml:Attribute Name="email"><saml:AttributeValue>${nameId}</saml:AttributeValue></saml:Attribute>` +
    `<saml:Attribute Name="role"><saml:AttributeValue>user</saml:AttributeValue></saml:Attribute>` +
    `</saml:AttributeStatement></saml:Assertion>`;
}

export function responseXml(assertions: string): string {
  return `<?xml version="1.0"?>` +
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_response-1" Version="2.0" IssueInstant="2020-01-01T00:00:00Z">` +
    `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
    assertions +
    `</samlp:Response>`;
}

/**
 * Signs the element bearing `id` (enveloped) with the IdP key and inserts the
 * resulting <Signature> as that element's first child (so the enveloped
 * transform — which only strips direct-child signatures — can remove it).
 */
export async function signElementById(
  xml: string,
  id: string,
  privateKey: CryptoKey,
): Promise<string> {
  const doc = new DOMParser().parseFromString(xml, "application/xml");
  const signedXml = new SignedXml();
  // Use exclusive c14n for the SignedInfo too (real IdPs do). Without this the
  // default inclusive c14n pulls in inherited samlp/saml namespaces only once
  // the signature is nested in the Response, breaking the round-trip.
  signedXml.XmlSignature.SignedInfo.CanonicalizationMethod.Algorithm =
    "http://www.w3.org/2001/10/xml-exc-c14n#";
  await signedXml.Sign(SIGN_ALG, privateKey, doc.documentElement as unknown as Element, {
    references: [
      { uri: `#${id}`, hash: "SHA-256", transforms: ["enveloped", "exc-c14n"] },
    ],
  });
  const sigEl = signedXml.GetXml();
  if (!sigEl) throw new Error("failed to produce signature element");
  const all = doc.getElementsByTagName("*");
  let target: Element | undefined;
  for (let i = 0; i < all.length; i++) {
    if (all[i].getAttribute("ID") === id || all[i].getAttribute("Id") === id) {
      target = all[i];
      break;
    }
  }
  if (!target) throw new Error(`no element with id ${id} to sign`);
  target.insertBefore(sigEl as unknown as Node, target.firstChild);
  return new XMLSerializer().serializeToString(doc);
}

/** Signs the assertion (the common case). */
export function signResponse(
  xml: string,
  privateKey: CryptoKey,
  assertionId = ASSERTION_ID,
): Promise<string> {
  return signElementById(xml, assertionId, privateKey);
}

export function b64(xml: string): string {
  return Buffer.from(xml, "utf8").toString("base64");
}
