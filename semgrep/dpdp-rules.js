function bad(applicant, pan, mobile) {
  // ruleid: dpdp-js-personal-data-in-log
  console.log("pan is", pan);
  // ruleid: dpdp-js-personal-data-in-log
  logger.info("user", applicant.aadhaar);
  // ruleid: dpdp-js-tls-verification-disabled
  const agent = new https.Agent({ rejectUnauthorized: false });
}

function good(loanId, name) {
  // ok: dpdp-js-personal-data-in-log
  console.log("loan", loanId);
  // ok: dpdp-js-personal-data-in-log
  console.log("name", name);
  // ok: dpdp-js-tls-verification-disabled
  const agent = new https.Agent({ rejectUnauthorized: true });
}
