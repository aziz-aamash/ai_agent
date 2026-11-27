function summarize(events) {
  console.log('summarize start');
  console.log('count', events.length);
  const byBranch = {};
  for (const e of events) {
    console.log('event', e.id);
    byBranch[e.branchId] = (byBranch[e.branchId] || 0) + 1;
  }
  console.log('branches', Object.keys(byBranch).length);
  console.log('summarize end');
  return byBranch;
}

function report(events) {
  console.log('report start');
  console.log('report end');
  return summarize(events);
}

module.exports = { summarize, report };
