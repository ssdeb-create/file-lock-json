// Deploy at https://script.google.com as a Web App:
//   Execute as: Me
//   Who has access: Anyone
// Then set Render env vars:
//   LFC_GMAIL_WEBHOOK_URL = <your Web App /exec URL>
//   LFC_GMAIL_WEBHOOK_TOKEN = <matching SECRET_TOKEN below>

const SECRET_TOKEN = "CHANGE_ME_TO_A_LONG_RANDOM_SECRET";

function doGet(e) {
  return ContentService
    .createTextOutput(JSON.stringify({ status: "ok", service: "LocalFileStudio-Mailer" }))
    .setMimeType(ContentService.MimeType.JSON);
}

function doPost(e) {
  try {
    const data = JSON.parse(e.postData.contents || "{}");
    const token = data.token || (e.parameter && e.parameter.token) || "";
    if (!SECRET_TOKEN || token !== SECRET_TOKEN) {
      return ContentService
        .createTextOutput(JSON.stringify({ status: "error", message: "Unauthorized" }))
        .setMimeType(ContentService.MimeType.JSON);
    }

    const to = String(data.to || "").trim();
    const subject = String(data.subject || "").trim();
    const body = String(data.body || "");
    const html = String(data.html || "");
    const fromName = String(data.from_name || "Local File Studio (No-Reply)").trim();
    const replyTo = String(data.reply_to || "no-reply@file-lock-json.onrender.com").trim();

    if (!to || !subject) {
      throw new Error("Missing recipient or subject.");
    }

    const options = {
      name: fromName,
      replyTo: replyTo
    };
    if (html) {
      options.htmlBody = html;
    }
    GmailApp.sendEmail(to, subject, body, options);

    return ContentService
      .createTextOutput(JSON.stringify({ status: "success" }))
      .setMimeType(ContentService.MimeType.JSON);
  } catch (err) {
    return ContentService
      .createTextOutput(JSON.stringify({ status: "error", message: String(err) }))
      .setMimeType(ContentService.MimeType.JSON);
  }
}
