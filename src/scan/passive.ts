import { redirectOf, RequestFailed, type Reply } from "../net/client.ts";
import { collect, judgeContent } from "./crawl.ts";
import type { Step } from "./engine.ts";
import { isHtml, pageFacts, replyFacts } from "./facts.ts";
import { readHtml } from "./html.ts";
import { displayUrl } from "./redact.ts";

const NO_HTTPS = "the site does not answer on HTTPS";
const EXPIRED = "CERT_HAS_EXPIRED";
const CERTIFICATE_PROBLEMS: Record<string, string> = {
  [EXPIRED]: "it has expired",
  CERT_NOT_YET_VALID: "it is not valid yet",
  ERR_TLS_CERT_ALTNAME_INVALID: "it was issued for another hostname",
  DEPTH_ZERO_SELF_SIGNED_CERT: "it is self-signed",
  SELF_SIGNED_CERT_IN_CHAIN: "its issuer is not a public certificate authority",
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: "its issuer is unknown, or the server does not send the full chain",
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: "its issuer is unknown, or the server does not send the full chain",
};

export const passiveSteps: Step[] = [
  {
    label: "HTTPS and certificate",
    mode: "passive",
    subjects: ["http", "tls", "tls-legacy"],
    plan: (scan) => [
      { do: "tls", url: `${scan.origin("https")}/` },
      { do: "tls-legacy", url: `${scan.origin("https")}/` },
      { do: "http", url: `${scan.origin("http")}/` },
    ],
    work: {
      async tls(scan, job) {
        const { available, problem: code, ...certificate } = await scan.handshake(job.url);
        scan.state.https = available;
        if (!available) return scan.judge("tls", { url: job.url, available, problem: code }, NO_HTTPS);
        const problem = CERTIFICATE_PROBLEMS[code] ?? code;
        if (!certificate.trusted) scan.note(`Browsers do not accept the certificate: ${problem}. The scan continued anyway.`);
        const expired = certificate.daysLeft < 0;
        scan.judge("tls", {
          url: job.url,
          available,
          problem,
          // Expiry is the only problem reported for an expired certificate, so there may be others.
          trusted: code === EXPIRED ? undefined : certificate.trusted,
          expired,
          protocol: certificate.protocol,
          issuer: certificate.issuer,
          "valid-to": certificate.validTo,
          "days-left": expired ? undefined : certificate.daysLeft,
          "lifetime-days": certificate.lifetimeDays,
        }, "the certificate has expired");
      },
      async "tls-legacy"(scan, job) {
        if (scan.state.https === false) return scan.miss(["tls-legacy"], NO_HTTPS);
        const { available, protocol } = await scan.handshake(job.url, { maxVersion: "TLSv1.1" });
        scan.judge("tls-legacy", { url: job.url, accepted: available, protocol });
      },
      async http(scan, job) {
        const url = `${scan.origin("http")}/`;
        let reply: Reply;
        try {
          reply = await scan.fetch(job.url);
        } catch (error) {
          // Nothing listens for plain HTTP, so nothing can be sent unencrypted.
          if (!job.hop && error instanceof RequestFailed && error.code === "ECONNREFUSED") {
            return scan.judge("http", { url, answered: false, upgrades: false });
          }
          throw error;
        }
        const next = redirectOf(reply);
        if (next?.protocol === "http:") {
          const hop = scan.nextHop(job, reply);
          if (hop) return [hop];
        }
        // An error page neither serves the site unencrypted nor shows where visitors are sent.
        if (reply.status >= 400) throw new RequestFailed(`plain HTTP answered with status ${reply.status}`);
        scan.judge("http", {
          url,
          answered: true,
          upgrades: next?.protocol === "https:",
          status: reply.status,
          location: next?.href ?? "",
        });
      },
    },
  },
  {
    label: "Headers, cookies and page content",
    mode: "passive",
    subjects: ["page", "cookie", "form", "resource"],
    plan(scan) {
      const target = new URL(scan.state.target);
      // The encrypted version is the one visitors should get, so it is examined whenever it exists.
      if (scan.state.https && target.protocol === "http:" && !target.port) target.protocol = "https:";
      if (scan.state.https === false && target.protocol === "https:") {
        target.protocol = "http:";
        scan.note("The site does not answer on HTTPS, so its page was read over unencrypted HTTP.");
      }
      // No later step needs more than the origin, so a secret in the entered address is not kept.
      scan.state.target = displayUrl(scan.state.target);
      return [{ do: "main", url: target.href }];
    },
    work: {
      async main(scan, job) {
        const reply = await scan.fetch(job.url);
        const redirect = redirectOf(reply);
        if (redirect && scan.state.mode === "active" && redirect.hostname !== scan.state.host) {
          scan.note(`${scan.state.host} redirects to ${redirect.hostname}, which is a different hostname. Verify and scan ${redirect.hostname} to test the pages there.`);
        }
        const hop = scan.nextHop(job, reply);
        if (hop) return [hop];
        if (reply.status < 200 || reply.status > 299) {
          // An error or block page does not show how the real site is configured.
          scan.note(`The page answered with status ${reply.status}, so its headers and content were not judged.`);
          throw new RequestFailed(`status ${reply.status}`);
        }
        scan.state.page = displayUrl(reply.url);
        const page = readHtml(isHtml(reply) ? reply.body.toString("utf8") : "", reply.url);
        scan.judge("page", pageFacts(reply, page));
        judgeContent(scan, reply, page);
        if (scan.state.mode === "active") collect(scan, reply, page, 0);
      },
    },
  },
  {
    label: "Security contact file",
    mode: "passive",
    subjects: ["security-txt"],
    plan: (scan) => [{ do: "security-txt", url: new URL("/.well-known/security.txt", scan.state.page || scan.state.target).href }],
    work: {
      async "security-txt"(scan, job) {
        const reply = await scan.fetch(job.url, { maxBytes: 64 * 1024 });
        const hop = scan.nextHop(job, reply);
        if (hop) return [hop];
        scan.judge("security-txt", replyFacts(reply));
      },
    },
  },
];
