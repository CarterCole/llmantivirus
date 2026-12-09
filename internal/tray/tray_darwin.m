// The macOS menu-bar item: a shield icon whose popover shows the
// dashboard's compact view, opened by a click or by a new incident.
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
#include "tray_darwin.h"
#include "_cgo_export.h"

@interface LLMAVTray : NSObject <WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler>
@property (strong) NSStatusItem *item;
@property (strong) NSPopover *popover;
@property (strong) WKWebView *web;
@property (copy) NSString *popupURL;
@property (copy) NSString *fullURL;
@end

static LLMAVTray *gTray;

static NSImage *symbolImage(NSString *name) {
    NSImage *img = nil;
    if (@available(macOS 11.0, *)) {
        img = [NSImage imageWithSystemSymbolName:name accessibilityDescription:@"llmantivirus"];
    }
    if (img) [img setTemplate:YES];
    return img;
}

static NSString *withoutFragment(NSString *s) {
    NSRange r = [s rangeOfString:@"#"];
    return r.location == NSNotFound ? s : [s substringToIndex:r.location];
}

@implementation LLMAVTray
- (void)setup {
    self.item = [[NSStatusBar systemStatusBar] statusItemWithLength:NSSquareStatusItemLength];
    NSStatusBarButton *b = self.item.button;
    b.target = self;
    b.action = @selector(clicked:);
    [b sendActionOn:(NSEventMaskLeftMouseUp | NSEventMaskRightMouseUp)];
    [self setLevel:0 tip:@"llmantivirus"];

    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    [cfg.userContentController addScriptMessageHandler:self name:@"llmav"]; // the panel's close button
    self.web = [[WKWebView alloc] initWithFrame:NSMakeRect(0, 0, 440, 600) configuration:cfg];
    self.web.navigationDelegate = self;
    self.web.UIDelegate = self;
    NSViewController *vc = [[NSViewController alloc] init];
    vc.view = self.web;
    self.popover = [[NSPopover alloc] init];
    self.popover.contentViewController = vc;
    self.popover.contentSize = NSMakeSize(440, 600);
    self.popover.behavior = NSPopoverBehaviorTransient;
    self.popover.animates = YES;
}

- (void)setLevel:(int)level tip:(NSString *)tip {
    NSArray *names = @[ @"shield.slash", @"checkmark.shield", @"exclamationmark.shield.fill", @"bolt.shield.fill" ];
    int i = level < 0 ? 0 : (level > 3 ? 3 : level);
    NSStatusBarButton *b = self.item.button;
    NSImage *img = symbolImage(names[i]);
    if (img) {
        b.image = img;
        b.title = @"";
    } else {
        b.image = nil;
        b.title = @"AV";
    }
    if (@available(macOS 10.14, *)) {
        b.contentTintColor = i == 2 ? [NSColor systemOrangeColor] : (i == 3 ? [NSColor systemRedColor] : nil);
    }
    b.toolTip = tip;
}

- (void)clicked:(id)sender {
    NSEvent *ev = [NSApp currentEvent];
    if (ev.type == NSEventTypeRightMouseUp || (ev.modifierFlags & NSEventModifierFlagControl)) {
        [self showMenu];
        return;
    }
    if (self.popover.shown) {
        [self.popover performClose:nil];
        return;
    }
    [self show:self.popupURL user:YES];
}

- (void)userContentController:(WKUserContentController *)ucc didReceiveScriptMessage:(WKScriptMessage *)message {
    if ([message.body isEqual:@"close"]) [self.popover performClose:nil];
}

- (void)showMenu {
    NSMenu *m = [[NSMenu alloc] init];
    [[m addItemWithTitle:@"Show llmantivirus" action:@selector(menuShow:) keyEquivalent:@""] setTarget:self];
    [[m addItemWithTitle:@"Open Full Dashboard" action:@selector(menuFull:) keyEquivalent:@""] setTarget:self];
    [m addItem:[NSMenuItem separatorItem]];
    [[m addItemWithTitle:@"Quit llmantivirus Tray" action:@selector(menuQuit:) keyEquivalent:@""] setTarget:self];
    self.item.menu = m;
    [self.item.button performClick:nil];
    self.item.menu = nil;
}

- (void)menuShow:(id)sender { [self show:self.popupURL user:YES]; }
- (void)menuFull:(id)sender {
    if (self.fullURL.length) [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:self.fullURL]];
}
- (void)menuQuit:(id)sender { [NSApp terminate:nil]; }

// show opens the panel. Opened by the user it closes when they click
// elsewhere; opened by an alert it stays until they close it, and doesn't
// take the keyboard from whatever they are doing.
- (void)show:(NSString *)url user:(BOOL)user {
    if (getenv("LLMAV_TRAY_DEBUG")) NSLog(@"llmantivirus tray: show %@ (current %@)", url, self.web.URL);
    if (url.length) {
        NSURL *u = [NSURL URLWithString:url];
        NSString *cur = self.web.URL.absoluteString;
        if (u && cur && [withoutFragment(cur) isEqualToString:withoutFragment(url)] && u.fragment.length) {
            // Same page, another incident: move to it without reloading.
            [self.web evaluateJavaScript:[NSString stringWithFormat:@"location.hash = '%@';", u.fragment] completionHandler:nil];
        } else if (u && ![cur isEqualToString:url]) {
            [self.web loadRequest:[NSURLRequest requestWithURL:u]];
        }
    }
    if (user) {
        if (@available(macOS 14.0, *)) {
            [NSApp activate];
        } else {
            [NSApp activateIgnoringOtherApps:YES];
        }
    }
    if (!self.popover.shown) {
        self.popover.behavior = user ? NSPopoverBehaviorTransient : NSPopoverBehaviorApplicationDefined;
        [self.popover showRelativeToRect:self.item.button.bounds ofView:self.item.button preferredEdge:NSRectEdgeMinY];
    }
    if (user) [self.popover.contentViewController.view.window makeKeyWindow];
}

// Only the local dashboard loads inside the popover; anything else opens
// in the browser.
- (void)webView:(WKWebView *)webView
    decidePolicyForNavigationAction:(WKNavigationAction *)action
                    decisionHandler:(void (^)(WKNavigationActionPolicy))handler {
    NSURL *u = action.request.URL;
    if (([u.scheme isEqualToString:@"http"] && [u.host isEqualToString:@"127.0.0.1"]) || [u.scheme isEqualToString:@"about"]) {
        handler(WKNavigationActionPolicyAllow);
        return;
    }
    if (u) [[NSWorkspace sharedWorkspace] openURL:u];
    handler(WKNavigationActionPolicyCancel);
}

- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)nav withError:(NSError *)error {
    NSLog(@"llmantivirus tray: couldn't load the panel: %@", error);
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)nav {
    if (getenv("LLMAV_TRAY_DEBUG")) NSLog(@"llmantivirus tray: loaded %@", webView.URL);
}

- (void)webViewWebContentProcessDidTerminate:(WKWebView *)webView {
    NSLog(@"llmantivirus tray: the panel's web process ended; reloading");
    [webView reload];
}

- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)nav withError:(NSError *)error {
    NSLog(@"llmantivirus tray: panel failed: %@", error);
}

- (WKWebView *)webView:(WKWebView *)webView
    createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration
               forNavigationAction:(WKNavigationAction *)action
                    windowFeatures:(WKWindowFeatures *)features {
    NSURL *u = action.request.URL;
    if ([u.host isEqualToString:@"127.0.0.1"]) u = [NSURL URLWithString:withoutFragment(u.absoluteString)];
    if (u) [[NSWorkspace sharedWorkspace] openURL:u];
    return nil;
}

- (void)webView:(WKWebView *)webView
    runJavaScriptConfirmPanelWithMessage:(NSString *)message
                        initiatedByFrame:(WKFrameInfo *)frame
                       completionHandler:(void (^)(BOOL))handler {
    NSAlert *a = [[NSAlert alloc] init];
    a.messageText = @"llmantivirus";
    a.informativeText = message;
    [a addButtonWithTitle:@"OK"];
    [a addButtonWithTitle:@"Cancel"];
    handler([a runModal] == NSAlertFirstButtonReturn);
}

- (void)webView:(WKWebView *)webView
    runJavaScriptAlertPanelWithMessage:(NSString *)message
                      initiatedByFrame:(WKFrameInfo *)frame
                     completionHandler:(void (^)(void))handler {
    NSAlert *a = [[NSAlert alloc] init];
    a.messageText = @"llmantivirus";
    a.informativeText = message;
    [a runModal];
    handler();
}
@end

void llmavTrayRun(void) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
        gTray = [[LLMAVTray alloc] init];
        [gTray setup];
        dispatch_async(dispatch_get_main_queue(), ^{ llmavTrayReady(); });
        [NSApp run];
    }
}

void llmavTraySetState(int level, const char *tip) {
    NSString *t = [NSString stringWithUTF8String:tip];
    dispatch_async(dispatch_get_main_queue(), ^{ [gTray setLevel:level tip:t]; });
}

void llmavTraySetURLs(const char *popup, const char *full) {
    NSString *p = [NSString stringWithUTF8String:popup];
    NSString *f = [NSString stringWithUTF8String:full];
    dispatch_async(dispatch_get_main_queue(), ^{
        BOOL changed = ![p isEqualToString:gTray.popupURL];
        gTray.popupURL = p;
        gTray.fullURL = f;
        if (changed && !gTray.popover.shown) { // preload, so the panel opens instantly
            [gTray.web loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:p]]];
        }
    });
}

void llmavTrayPopup(const char *url) {
    NSString *u = [NSString stringWithUTF8String:url];
    dispatch_async(dispatch_get_main_queue(), ^{ [gTray show:u user:NO]; });
}

void llmavTrayQuit(void) {
    dispatch_async(dispatch_get_main_queue(), ^{ [NSApp terminate:nil]; });
}
