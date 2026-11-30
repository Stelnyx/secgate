// ruleid: stelnyx.js.security.dangerous-inner-html
<div dangerouslySetInnerHTML={{__html: post.body}} />;

// ruleid: stelnyx.js.security.dangerous-inner-html
<span dangerouslySetInnerHTML={{__html: req.query.html}} />;

// ok: stelnyx.js.security.dangerous-inner-html
<div dangerouslySetInnerHTML={{__html: "<b>ok</b>"}} />;

// ok: stelnyx.js.security.dangerous-inner-html
<div dangerouslySetInnerHTML={{__html: sanitizeHtml(post.body)}} />;
