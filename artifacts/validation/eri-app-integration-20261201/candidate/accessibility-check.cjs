// Preload for the disposable operational browser runner. AXE_SCRIPT points to axe.min.js.
const path = require('node:path');
const fs = require('node:fs/promises');
const suite = require(path.resolve('scripts/qualify_operational_ui.cjs'));
const original = suite.qualify;
suite.qualify = async function(args) {
  const results = [];
  const scriptURL = args.address+'/assets/qualification-axe.min.js';
  await args.page.route(scriptURL, route => route.fulfill({path:process.env.AXE_SCRIPT,contentType:'application/javascript'}));
  const capture = args.page.screenshot.bind(args.page);
  args.page.screenshot = async options => {
    const shot = await capture(options);
    const name = path.basename(options.path,'.png');
    if (/^(mobile|desktop|tablet)-(dark|light)-/.test(name)) {
      if (!await args.page.evaluate(() => Boolean(window.axe))) await args.page.addScriptTag({url:scriptURL});
      const output = await args.page.evaluate(async () => window.axe.run(document,{
        runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa']},
      }));
      results.push({screen:name,violations:output.violations.map(v=>({id:v.id,impact:v.impact,description:v.help,
        targets:v.nodes.map(n=>n.target)})),manual_review:output.incomplete.map(v=>v.id)});
      await fs.writeFile(path.join(args.output,'accessibility.json'),JSON.stringify(results,null,2));
    }
    return shot;
  };
  await original(args);
};
