// Calls the API and shows its answers. Every decision, such as who may start an active scan, is made on the server.

const $ = (id) => document.getElementById(id);
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const capital = (text) => text.charAt(0).toUpperCase() + text.slice(1);
const dateTime = new Intl.DateTimeFormat("en-GB", { dateStyle: "long", timeStyle: "short" });
const RETRY_MS = 3000;
const MAX_FAILURES = 20;

let stopRequested = false;
/** The address that the shown token is for. */
let tokenUrl = "";

/** Builds an element. Strings become text nodes, so nothing from a scanned site can turn into markup. */
function el(tag, properties, ...children) {
  const element = Object.assign(document.createElement(tag), properties);
  element.append(...children.filter((child) => child !== "" && child !== null && child !== undefined));
  return element;
}

async function call(path, body) {
  const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const answer = await response.json().catch(() => ({}));
  if (response.ok) return answer;
  const fallback = response.status === 429 ? "Too many requests. Wait a minute, then try again." : `The server answered with status ${response.status}. Try again.`;
  throw Object.assign(new Error(answer.error ?? fallback), { status: response.status, retry: answer.retry, details: answer.details });
}

function showError(place, error) {
  // Without a status there was no answer at all.
  const message = error.status ? error.message : "The server could not be reached. Check your connection, then try again.";
  if (!error.status) console.error(error);
  $(place).replaceChildren(el("p", {}, message), ...(error.details?.length ? [el("ul", {}, ...error.details.map((detail) => el("li", {}, detail)))] : []));
}

function clearErrors() {
  for (const place of document.querySelectorAll(".error[role=alert]")) place.replaceChildren();
}

function setBusy(busy) {
  for (const fieldset of document.querySelectorAll("fieldset")) fieldset.disabled = busy;
}

/** Shows only the parts of the page that belong to the given state. */
function show({ progress = false, results = false }) {
  $("progress").hidden = !progress;
  $("results").hidden = !results;
  $("label-result").hidden = !results;
  $("active").hidden = progress;
  $("marker").hidden = true;
}

async function scan(url, mode, consent, errorPlace) {
  clearErrors();
  setBusy(true);
  try {
    let state = await call("/api/scans", { url, mode, consent });
    stopRequested = false;
    $("stop").disabled = false;
    $("stop").textContent = "Stop scan";
    $("label-title").textContent = state.host;
    $("label-text").textContent = `${capital(mode)} scan is running`;
    show({ progress: true });
    showProgress(state);
    $("progress-title").focus();
    let failures = 0;
    while (!state.finished) {
      try {
        state = await call(`/api/scans/${state.id}/run`, { stop: stopRequested });
        failures = 0;
        showProgress(state);
      } catch (error) {
        // The server gives up on a test that broke a call and lists it as not completed, so the scan can go on.
        const temporary = error.retry || !error.status || error.status === 429 || error.status >= 500;
        if (!temporary || ++failures >= MAX_FAILURES) throw error;
        await wait(RETRY_MS);
      }
    }
    showResults(state);
  } catch (error) {
    if (!$("progress").hidden) {
      show({});
      $("label-text").textContent = "The scan could not be finished.";
      document.title = "Scan not finished, SiteAudit";
    }
    showError(errorPlace, error);
  } finally {
    setBusy(false);
  }
}

function showProgress({ host, mode, progress, steps }) {
  const percent = Math.round(progress * 100);
  const current = steps.findIndex(({ status }) => status === "running");
  const status = current < 0 ? "Finished" : `Step ${current + 1} of ${steps.length}: ${steps[current].label}`;
  $("progress-title").textContent = `${capital(mode)} scan of ${host}`;
  $("track").setAttribute("aria-valuenow", percent);
  $("fill").style.width = `${percent}%`;
  // Set only when it changes, because every change is read out by screen readers.
  if ($("progress-status").textContent !== status) $("progress-status").textContent = status;
  $("steps").replaceChildren(...steps.map((step) => el("li", { className: step.status }, step.label, el("span", { className: "visually-hidden" }, `, ${step.status}`))));
  document.title = `${percent}%, scanning ${host}`;
}

function showResults({ id, summary }) {
  const { host, grade, score, counts, findings, readiness, passed, unfinished, notes } = summary;
  show({ results: true });

  $("label-title").replaceChildren(host, el("span", { className: "visually-hidden" }, grade ? `: grade ${grade}, ${score} of 100 points` : ": no grade"));
  $("label-text").textContent = `${capital(summary.mode)} scan, ${dateTime.format(summary.startedAt)}${grade ? "" : ". No grade, because the page could not be read."}`;
  if (grade) pointAt(grade, score);
  $("counts").replaceChildren(...Object.entries(counts).map(([severity, count]) => el("div", { className: count ? severity : "" }, el("dt", {}, capital(severity)), el("dd", {}, String(count)))));
  $("rating").textContent = readiness.rating;
  $("download").href = `/api/scans/${id}/report`;
  $("to-active").hidden = summary.mode === "active";

  $("notes").replaceChildren(...notes.map((note) => el("li", {}, note)));
  $("findings").replaceChildren(...findingGroups(counts, findings));
  $("readiness").replaceChildren(
    el("p", { className: "rating" }, readiness.rating),
    el("p", {}, readiness.notice),
    el("h3", {}, "Signs found"),
    readiness.signs.length ? el("ul", {}, ...readiness.signs.map(({ name, evidence }) => el("li", {}, `${name}: `, el("span", { className: "code" }, evidence)))) : el("p", {}, "None."),
    ...(readiness.advice.length ? [el("h3", {}, "Recommendations"), el("ul", {}, ...readiness.advice.map((advice) => el("li", {}, advice)))] : []),
  );
  $("passed-title").textContent = `Passed (${passed.length})`;
  $("passed").replaceChildren(...passed.map((name) => el("li", {}, name)));
  $("unfinished-title").textContent = `Not completed (${unfinished.length})`;
  $("unfinished").replaceChildren(...unfinished.map(({ name, reason }) => el("li", {}, `${name}: ${reason}`)));
  $("unfinished-details").hidden = !unfinished.length;
  $("limits").textContent = summary.limits;

  if (summary.mode === "passive") {
    setActiveUrl(summary.origin || summary.target);
    $("unlock").open = true;
  }
  document.title = `${grade ? `Grade ${grade}` : "No grade"}, ${host}`;
  $("label-title").focus();
}

/** Slides the arrow down the scale to the grade. */
function pointAt(grade, score) {
  const marker = $("marker");
  $("marker-grade").textContent = grade;
  $("marker-score").textContent = score;
  marker.dataset.grade = "A";
  marker.hidden = false;
  marker.getBoundingClientRect(); // Makes the browser draw the start position first.
  marker.dataset.grade = grade;
}

function findingGroups(counts, findings) {
  if (!findings.length) return [el("p", {}, "The completed checks found no problems.")];
  return Object.keys(counts).filter((severity) => counts[severity]).flatMap((severity, index) => [
    el("h3", { className: `group ${severity}` }, `${capital(severity)} (${counts[severity]})`),
    // The most severe group starts open.
    ...findings.filter((finding) => finding.severity === severity).map((finding) => findingDetails(finding, index === 0)),
  ]);
}

function findingDetails({ name, confidence, why, fix, reference, places, more }, open) {
  return el("details", { open },
    el("summary", {}, el("span", {}, name), el("span", { className: "confidence" }, capital(confidence))),
    el("dl", {},
      el("dt", {}, "Where"),
      el("dd", {}, el("ul", { className: "places" },
        ...places.map(({ url, evidence }) => el("li", {}, url, el("span", { className: "code" }, evidence))),
        more ? el("li", {}, `And ${more} more places`) : "")),
      el("dt", {}, "Why it matters"),
      el("dd", {}, why),
      el("dt", {}, "How to fix it"),
      el("dd", {}, fix, reference ? el("p", {}, el("a", { href: reference, target: "_blank", rel: "noopener noreferrer" }, "Read more", el("span", { className: "visually-hidden" }, ` about: ${name} (opens in a new tab)`))) : "")));
}

/** Another address needs another token, so the instructions for the old one are hidden. */
function setActiveUrl(url) {
  if ($("active-url").value !== url) $("active-url").value = url;
  if (url !== tokenUrl) $("unlock-steps").hidden = true;
}

$("passive-form").addEventListener("submit", (event) => {
  event.preventDefault();
  scan($("url").value, "passive", $("consent").checked, "passive-error");
});

$("url").addEventListener("input", () => setActiveUrl($("url").value));
$("active-url").addEventListener("input", () => setActiveUrl($("active-url").value));

$("stop").addEventListener("click", () => {
  stopRequested = true;
  $("stop").disabled = true;
  $("stop").textContent = "Stopping";
});

$("token-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  clearErrors();
  setBusy(true);
  try {
    const url = $("active-url").value;
    const { host, token, expires, file, record } = await call("/api/verification", { url });
    tokenUrl = url;
    $("token").textContent = token;
    $("token-host").textContent = host;
    $("token-expires").textContent = dateTime.format(expires);
    $("token-file").textContent = file;
    $("token-record").textContent = record;
    $("copy-status").textContent = "";
    $("unlock-steps").hidden = false;
    $("copy").focus();
  } catch (error) {
    showError("token-error", error);
  } finally {
    setBusy(false);
  }
});

$("copy").addEventListener("click", async () => {
  const copied = await navigator.clipboard.writeText($("token").textContent).then(() => true, () => false);
  if (!copied) getSelection().selectAllChildren($("token"));
  $("copy-status").textContent = copied ? "Copied" : "Press Ctrl+C to copy the selected token";
});

$("active-form").addEventListener("submit", (event) => {
  event.preventDefault();
  scan(tokenUrl, "active", $("active-consent").checked, "active-error");
});
