package com.happwner.hook

import android.net.Uri
import android.util.Log
import android.webkit.WebView
import android.webkit.WebViewClient
import com.happwner.data.ModuleIds
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.net.URL
import java.util.Collections
import java.util.WeakHashMap

/** Installs best-effort URL capture hooks in the target app process. */
internal class LinkCaptureHook(
	private val isEnabled: () -> Boolean,
	private val saveUrl: (String, String) -> Unit
) {
	companion object {
		private val httpConnectionClasses = Collections.newSetFromMap(
			Collections.synchronizedMap(WeakHashMap<Class<*>, Boolean>()))
		private val hookedCronetBuilders = Collections.newSetFromMap(
			Collections.synchronizedMap(WeakHashMap<Class<*>, Boolean>()))
		private val hookedCronetRequests = Collections.newSetFromMap(
			Collections.synchronizedMap(WeakHashMap<Class<*>, Boolean>()))
		private val cronetBuilderUrls = Collections.synchronizedMap(WeakHashMap<Any, String>())
		private val cronetRequestUrls = Collections.synchronizedMap(WeakHashMap<Any, String>())
	}

	private inline fun guardHook(where: String, body: () -> Unit) {
		try { body() } catch (throwable: Throwable) {
			Log.w(ModuleIds.LOG_LSP,
				"hook $where failed: ${throwable.javaClass.simpleName}: ${throwable.message}")
		}
	}

	fun install(lpparam: XC_LoadPackage.LoadPackageParam) {
		val pkg = lpparam.packageName
		val loader = lpparam.classLoader

		// 1a. java.net.URL(String): HttpURLConnection and anything that constructs a URL.
		try {
			XposedHelpers.findAndHookConstructor(URL::class.java, String::class.java,
				object : XC_MethodHook() {
				override fun beforeHookedMethod(param: MethodHookParam) =
					guardHook("linkCapture") { maybeSaveHttpLink(param.args.getOrNull(0), pkg) }
			})
		} catch (error: Throwable) { Log.e(ModuleIds.LOG_LSP,
			"link capture: URL ctor hook failed: ${error.message}") }

		// Capture at the java.net connection boundary as well as URL construction. Install on
		// concrete URLConnection implementations returned by URL.openConnection().
		try {
			XposedHelpers.findAndHookMethod(URL::class.java, "openConnection", object : XC_MethodHook() {
				override fun afterHookedMethod(param: MethodHookParam) = guardHook("linkCapture") {
					val connection = param.result ?: return@guardHook
					val type = connection.javaClass
					if (!java.net.HttpURLConnection::class.java.isAssignableFrom(type)) return@guardHook
					if (!httpConnectionClasses.add(type)) return@guardHook
					val url = XposedHelpers.callMethod(connection, "getURL")
					val hook = object : XC_MethodHook() {
						override fun beforeHookedMethod(param: MethodHookParam) = guardHook("linkCapture") {
							maybeSaveHttpLink(XposedHelpers.callMethod(param.thisObject, "getURL"), pkg)
						}
					}
					XposedBridge.hookAllMethods(type, "connect", hook)
					XposedBridge.hookAllMethods(type, "getInputStream", hook)
					XposedBridge.hookAllMethods(type, "getOutputStream", hook)
					XposedBridge.hookAllMethods(type, "getResponseCode", hook)
					maybeSaveHttpLink(url, pkg)
				}
			})
		} catch (error: Throwable) { Log.e(ModuleIds.LOG_LSP,
			"link capture: URL.openConnection hook failed: ${error.message}") }

		// 1b. Uri.parse(String): the near-universal "I have a URL string" point on Android.
		try {
			XposedHelpers.findAndHookMethod(Uri::class.java, "parse", String::class.java,
				object : XC_MethodHook() {
				override fun beforeHookedMethod(param: MethodHookParam) =
					guardHook("linkCapture") { maybeSaveHttpLink(param.args.getOrNull(0), pkg) }
			})
		} catch (error: Throwable) { Log.e(ModuleIds.LOG_LSP,
			"link capture: Uri.parse hook failed: ${error.message}") }

		// 2a. All Request.Builder.url overloads (String, URL, HttpUrl).
		XposedHelpers.findClassIfExists("okhttp3.Request\$Builder", loader)?.let { builderClass ->
			try {
				XposedBridge.hookAllMethods(builderClass, "url", object : XC_MethodHook() {
					override fun beforeHookedMethod(param: MethodHookParam) =
						guardHook("linkCapture") { maybeSaveHttpLink(param.args.getOrNull(0), pkg) }
				})
			} catch (error: Throwable) { Log.e(ModuleIds.LOG_LSP,
				"link capture: okhttp Builder.url hook failed: ${error.message}") }
		}

		// Observe OkHttp calls when execution begins, not only when a Request is constructed.
		// Hook both common RealCall implementations and retain the public Call fallback when
		// the app embeds/shades a different package name.
		val callClasses = listOf("okhttp3.RealCall", "okhttp3.internal.connection.RealCall")
			.mapNotNull { XposedHelpers.findClassIfExists(it, loader) }
		for (callClass in callClasses) {
			for (methodName in arrayOf("execute", "enqueue")) {
				try {
					XposedBridge.hookAllMethods(callClass, methodName, object : XC_MethodHook() {
						override fun beforeHookedMethod(param: MethodHookParam) = guardHook("linkCapture") {
							maybeSaveHttpLink(XposedHelpers.callMethod(param.thisObject, "request")
								.let { XposedHelpers.callMethod(it, "url") }, pkg)
						}
					})
				} catch (_: Throwable) {}
			}
		}

		// 2b. Capture relative Retrofit @Url values after OkHttp resolves them against baseUrl.
		XposedHelpers.findClassIfExists("okhttp3.HttpUrl", loader)?.let { httpUrlClass ->
			try {
				XposedBridge.hookAllMethods(httpUrlClass, "resolve", object : XC_MethodHook() {
					override fun afterHookedMethod(param: MethodHookParam) =
						guardHook("linkCapture") { maybeSaveHttpLink(param.result, pkg) }
				})
			} catch (error: Throwable) { Log.e(ModuleIds.LOG_LSP,
				"link capture: HttpUrl.resolve hook failed: ${error.message}") }
		}

		// WebView navigations and resource requests. Request URLs may arrive as Uri or
		// WebResourceRequest; maybeSaveHttpLink stringifies both without depending on API level.
		try {
			XposedBridge.hookAllMethods(android.webkit.WebView::class.java, "loadUrl",
				object : XC_MethodHook() {
					override fun beforeHookedMethod(param: MethodHookParam) =
						guardHook("linkCapture") { maybeSaveHttpLink(param.args.getOrNull(0), pkg) }
				})
			XposedBridge.hookAllMethods(android.webkit.WebView::class.java, "postUrl",
				object : XC_MethodHook() {
					override fun beforeHookedMethod(param: MethodHookParam) =
						guardHook("linkCapture") { maybeSaveHttpLink(param.args.getOrNull(0), pkg) }
				})
		} catch (error: Throwable) { Log.e(ModuleIds.LOG_LSP,
			"link capture: WebView navigation hooks failed: ${error.message}") }
		try {
			val clientClass = android.webkit.WebViewClient::class.java
			for (method in arrayOf("shouldInterceptRequest", "shouldOverrideUrlLoading")) {
				XposedBridge.hookAllMethods(clientClass, method, object : XC_MethodHook() {
					override fun beforeHookedMethod(param: MethodHookParam) = guardHook("linkCapture") {
						param.args.forEach { arg ->
							val requestUrl = when (arg) {
								is Uri, is CharSequence, is URL -> arg
								null -> null
								else -> try { XposedHelpers.callMethod(arg, "getUrl") } catch (_: Throwable) { null }
							}
							maybeSaveHttpLink(requestUrl, pkg)
						}
					}
				})
			}
		} catch (error: Throwable) { Log.e(ModuleIds.LOG_LSP,
			"link capture: WebViewClient hooks failed: ${error.message}") }

		// Cronet's public API receives the URL on newUrlRequestBuilder. Retain it by
		// builder identity, then transfer it to the UrlRequest produced by build().
		XposedHelpers.findClassIfExists("org.chromium.net.ExperimentalCronetEngine", loader)?.let { cronet ->
			try {
				XposedBridge.hookAllMethods(cronet, "newUrlRequestBuilder", object : XC_MethodHook() {
					override fun beforeHookedMethod(param: MethodHookParam) = guardHook("linkCapture") {
						maybeSaveHttpLink(param.args.getOrNull(0), pkg)
					}
					override fun afterHookedMethod(param: MethodHookParam) = guardHook("linkCapture") {
						val builder = param.result ?: return@guardHook
						val url = param.args.getOrNull(0) ?: return@guardHook
						cronetBuilderUrls[builder] = url.toString()
						val builderClass = builder.javaClass
						if (hookedCronetBuilders.add(builderClass)) {
							XposedBridge.hookAllMethods(builderClass, "build", object : XC_MethodHook() {
								override fun afterHookedMethod(buildParam: MethodHookParam) = guardHook("linkCapture") {
								val request = buildParam.result ?: return@guardHook
									cronetBuilderUrls[buildParam.thisObject]?.let {
										cronetRequestUrls[request] = it
								}
								val requestClass = request.javaClass
								if (hookedCronetRequests.add(requestClass)) {
									XposedBridge.hookAllMethods(requestClass, "start", object : XC_MethodHook() {
										override fun beforeHookedMethod(startParam: MethodHookParam) = guardHook("linkCapture") {
										cronetRequestUrls[startParam.thisObject]?.let { maybeSaveHttpLink(it, pkg) }
									}
									})
								}
							}
						})
					}
				}
			})
			} catch (error: Throwable) { Log.e(ModuleIds.LOG_LSP,
				"link capture: Cronet hooks failed: ${error.message}") }
		}

		// 2c. Final built Request URL catches requests where the URL was assembled by builders.
		XposedHelpers.findClassIfExists("okhttp3.Request\$Builder", loader)?.let { builderClass ->
			try {
				XposedBridge.hookAllMethods(builderClass, "build", object : XC_MethodHook() {
					override fun afterHookedMethod(param: MethodHookParam) = guardHook("linkCapture") {
						val request = param.result ?: return@guardHook
						val url = XposedHelpers.callMethod(request, "url")
						maybeSaveHttpLink(url, pkg)
					}
				})
			} catch (error: Throwable) { Log.e(ModuleIds.LOG_LSP,
				"link capture: Request.Builder.build hook failed: ${error.message}") }
		}

		// 2b. okhttp3.HttpUrl.get/parse(String) - the other common entry; only one of the two
		// exists per okhttp version, so a miss on the other is expected.
		XposedHelpers.findClassIfExists("okhttp3.HttpUrl", loader)?.let { httpUrlClass ->
			for (methodName in arrayOf("get", "parse")) {
				try {
					XposedHelpers.findAndHookMethod(httpUrlClass, methodName, String::class.java,
						object : XC_MethodHook() {
						override fun beforeHookedMethod(param: MethodHookParam) =
							guardHook("linkCapture") { maybeSaveHttpLink(param.args.getOrNull(0), pkg) }
					})
				} catch (_: Throwable) {}
			}
		}
	}

	// http(s) only - other schemes (incy://, vless://, content://, ...) are dropped, since only
	// subscription URLs matter here. No dedup: Happwner dedups on the receiving side.
	private fun maybeSaveHttpLink(raw: Any?, pkg: String) {
		if (!isEnabled()) return
		val text = when (raw) {
			is CharSequence -> raw.toString()
			is URL -> raw.toExternalForm()
			null -> return
			else -> try { raw.toString() } catch (_: Throwable) { return }
		}
		val isHttp = text.regionMatches(0, "http://", 0, 7, ignoreCase = true) ||
						text.regionMatches(0, "https://", 0, 8, ignoreCase = true)
		if (!isHttp || text.length > 8192) return
		saveUrl(text, pkg)
	}

}
