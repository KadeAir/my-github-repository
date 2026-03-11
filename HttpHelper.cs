using System;
using System.Collections.Generic;
using System.Text;
using System.Net;
using System.IO;
using System.Text.RegularExpressions;
using System.IO.Compression;
using System.Security.Cryptography.X509Certificates;
using System.Net.Security;
using System.Linq;
using System.Net.Cache;
using System.Net.Http;
using System.Net.Http.Headers;

namespace SufeiUtil
{
    /// <summary>
    /// Http连接操作帮助类（基于 HttpClient 实现，线程安全，避免全局证书回调）
    /// </summary>
    public class HttpHelper
    {
        /// <summary>
        /// 执行请求并返回结果
        /// </summary>
        /// <param name="item"></param>
        /// <returns></returns>
        public HttpResult GetHtml(HttpItem item)
        {
            var result = new HttpResult();
            if (item == null) throw new ArgumentNullException(nameof(item));
            if (string.IsNullOrWhiteSpace(item.URL))
            {
                result.Html = "URL is null or empty";
                return result;
            }

            try
            {
                // Create handler per-request so we can configure per-request cert validation, proxy, cookies etc.
                var handler = new HttpClientHandler
                {
                    AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
                    UseCookies = true,
                    CookieContainer = new CookieContainer(),
                    AllowAutoRedirect = item.Allowautoredirect,
                    MaxAutomaticRedirections = item.MaximumAutomaticRedirections > 0 ? item.MaximumAutomaticRedirections : 50,
                    Credentials = item.ICredentials
                };

                // Proxy handling
                if (!string.IsNullOrWhiteSpace(item.ProxyIp))
                {
                    bool isIeProxy = item.ProxyIp.ToLower().Contains("ieproxy");
                    if (!isIeProxy)
                    {
                        if (item.ProxyIp.Contains(":"))
                        {
                            var parts = item.ProxyIp.Split(':');
                            var proxy = new WebProxy(parts[0].Trim(), int.Parse(parts[1].Trim()))
                            {
                                Credentials = new NetworkCredential(item.ProxyUserName, item.ProxyPwd)
                            };
                            handler.Proxy = proxy;
                            handler.UseProxy = true;
                        }
                        else
                        {
                            var proxy = new WebProxy(item.ProxyIp, false)
                            {
                                Credentials = new NetworkCredential(item.ProxyUserName, item.ProxyPwd)
                            };
                            handler.Proxy = proxy;
                            handler.UseProxy = true;
                        }
                    }
                    else
                    {
                        // IE proxy case: if caller provided a WebProxy via WebProxy property, use it
                        handler.Proxy = item.WebProxy;
                        handler.UseProxy = item.WebProxy != null;
                    }
                }
                else
                {
                    handler.Proxy = item.WebProxy;
                    handler.UseProxy = item.WebProxy != null;
                }

                // Client certificates
                if (!string.IsNullOrWhiteSpace(item.CerPath))
                {
                    try
                    {
                        var cert = new X509Certificate2(item.CerPath);
                        handler.ClientCertificates.Add(cert);
                    }
                    catch
                    {
                        // load failed - ignore here, will surface if server requires cert
                    }
                }
                if (item.ClentCertificates != null && item.ClentCertificates.Count > 0)
                {
                    foreach (X509Certificate c in item.ClentCertificates)
                    {
                        handler.ClientCertificates.Add(c);
                    }
                }

                // Per-request server certificate validation if explicitly allowed (dangerous — opt-in)
                if (item.AllowInvalidCertificate)
                {
                    handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
                }

                using (var client = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(item.Timeout) })
                {
                    // Ensure HTTP version
                    HttpRequestMessage request = new HttpRequestMessage(new HttpMethod(item.Method ?? "GET"), item.URL);
                    if (item.ProtocolVersion != null) request.Version = item.ProtocolVersion;

                    // Headers (safe mapping)
                    if (!string.IsNullOrWhiteSpace(item.Accept)) TryAddHeader(request.Headers, "Accept", item.Accept);
                    if (!string.IsNullOrWhiteSpace(item.UserAgent)) TryAddHeader(request.Headers, "User-Agent", item.UserAgent);
                    if (!string.IsNullOrWhiteSpace(item.Referer)) TryAddHeader(request.Headers, "Referer", item.Referer);
                    if (!string.IsNullOrWhiteSpace(item.Host)) request.Headers.Host = item.Host;
                    client.DefaultRequestHeaders.ExpectContinue = item.Expect100Continue;

                    // Custom headers - add carefully (some belong to content)
                    if (item.Header != null && item.Header.Count > 0)
                    {
                        foreach (string key in item.Header.AllKeys)
                        {
                            // skip restricted headers that we already set
                            if (string.Equals(key, "Content-Type", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(key, "Content-Length", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(key, "Host", StringComparison.OrdinalIgnoreCase))
                                continue;

                            TryAddHeader(request.Headers, key, item.Header[key]);
                        }
                    }

                    // Cookies
                    if (!string.IsNullOrEmpty(item.Cookie))
                    {
                        try
                        {
                            handler.CookieContainer.SetCookies(new Uri(item.URL), item.Cookie);
                        }
                        catch { }
                    }
                    if (item.ResultCookieType == ResultCookieType.CookieCollection && item.CookieCollection != null && item.CookieCollection.Count > 0)
                    {
                        foreach (Cookie c in item.CookieCollection)
                        {
                            handler.CookieContainer.Add(new Uri(item.URL), c);
                        }
                    }

                    // Content for non-GET
                    if (!request.Method.Method.Equals("GET", StringComparison.OrdinalIgnoreCase) &&
                        !request.Method.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase))
                    {
                        HttpContent content = null;
                        // choose encoding for POST
                        Encoding contentEncoding = item.PostEncoding ?? item.PostEncoding ?? item.Encoding ?? Encoding.UTF8;

                        if (item.PostDataType == PostDataType.Byte && item.PostdataByte != null && item.PostdataByte.Length > 0)
                        {
                            content = new ByteArrayContent(item.PostdataByte);
                        }
                        else if (item.PostDataType == PostDataType.FilePath && !string.IsNullOrWhiteSpace(item.Postdata))
                        {
                            // treat file as raw body (original behaviour)
                            byte[] bytes = File.ReadAllBytes(item.Postdata);
                            content = new ByteArrayContent(bytes);
                        }
                        else
                        {
                            string body = item.Postdata ?? string.Empty;
                            content = new StringContent(body, contentEncoding);
                        }

                        // Content-Type handling
                        if (!string.IsNullOrWhiteSpace(item.ContentType))
                        {
                            MediaTypeHeaderValue mth;
                            if (MediaTypeHeaderValue.TryParse(item.ContentType, out mth))
                            {
                                content.Headers.ContentType = mth;
                            }
                            else
                            {
                                // fallback: set as string
                                content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                            }
                        }

                        request.Content = content;
                    }

                    // Optional: bind local endpoint is not supported by HttpClient directly.
                    // If caller provided connection limit, set ServicePoint connection limit for this URI (global-ish).
                    try
                    {
                        Uri uriTmp = new Uri(item.URL);
                        var sp = ServicePointManager.FindServicePoint(uriTmp);
                        if (item.Connectionlimit > 0) sp.ConnectionLimit = item.Connectionlimit;
                        sp.Expect100Continue = item.Expect100Continue;
                    }
                    catch { }

                    // send request
                    HttpResponseMessage resp = null;
                    try
                    {
                        resp = client.SendAsync(request).GetAwaiter().GetResult();
                    }
                    catch (HttpRequestException hre)
                    {
                        result.Html = hre.Message;
                        return result;
                    }

                    // status
                    result.StatusCode = resp.StatusCode;
                    result.StatusDescription = resp.ReasonPhrase;
                    // Response URI (after redirects)
                    try { result.ResponseUri = resp.RequestMessage.RequestUri.ToString(); } catch { result.ResponseUri = item.URL; }

                    // Headers: combine response headers and content headers into WebHeaderCollection
                    var whc = new WebHeaderCollection();
                    foreach (var h in resp.Headers)
                    {
                        foreach (var v in h.Value)
                        {
                            try { whc.Add(h.Key, v); } catch { }
                        }
                    }
                    foreach (var h in resp.Content.Headers)
                    {
                        foreach (var v in h.Value)
                        {
                            try { whc.Add(h.Key, v); } catch { }
                        }
                    }
                    result.Header = whc;

                    // Cookies result
                    try
                    {
                        var cookies = handler.CookieContainer.GetCookies(new Uri(item.URL));
                        if (cookies != null && cookies.Count > 0)
                        {
                            result.CookieCollection = cookies;
                            // produce string cookie header from cookies
                            var sb = new StringBuilder();
                            foreach (Cookie c in cookies) { if (sb.Length > 0) sb.Append("; "); sb.Append($"{c.Name}={c.Value}"); }
                            result.Cookie = sb.ToString();
                        }
                        else
                        {
                            // try set-cookie header if present
                            if (whc["Set-Cookie"] != null) result.Cookie = whc["Set-Cookie"];
                        }
                    }
                    catch { }

                    // Read bytes
                    byte[] responseBytes = null;
                    try
                    {
                        responseBytes = resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
                        if (responseBytes != null && responseBytes.Length > 0)
                        {
                            if (item.ResultType == ResultType.Byte) result.ResultByte = responseBytes;

                            // determine encoding
                            Encoding finalEncoding = item.Encoding ?? item.PostEncoding ?? Encoding.UTF8;

                            // try response charset
                            string charset = null;
                            try
                            {
                                charset = resp.Content.Headers.ContentType?.CharSet;
                            }
                            catch { charset = null; }

                            if (!string.IsNullOrWhiteSpace(charset))
                            {
                                try
                                {
                                    finalEncoding = Encoding.GetEncoding(charset.Trim('"').Trim());
                                }
                                catch { finalEncoding = finalEncoding; }
                            }
                            else
                            {
                                // try meta tag detection (fallback)
                                try
                                {
                                    string temp = Encoding.Default.GetString(responseBytes);
                                    Match meta = Regex.Match(temp, "<meta[^<]*charset=([^<]*)[\"']", RegexOptions.IgnoreCase);
                                    if (meta != null && meta.Groups.Count > 0)
                                    {
                                        string cs = meta.Groups[1].Value.ToLower().Trim().Replace("\"", "").Replace("'", "").Replace(";", "");
                                        if (!string.IsNullOrEmpty(cs))
                                        {
                                            try { finalEncoding = Encoding.GetEncoding(cs == "iso-8859-1" ? "gbk" : cs); } catch { }
                                        }
                                    }
                                }
                                catch { }
                            }

                            result.Html = finalEncoding.GetString(responseBytes);
                            if (item.IsToLower) result.Html = result.Html.ToLower();
                        }
                        else
                        {
                            result.Html = string.Empty;
                        }
                    }
                    catch (Exception ex)
                    {
                        result.Html = ex.Message;
                    }

                    return result;
                }
            }
            catch (Exception ex)
            {
                return new HttpResult { Html = ex.Message, StatusDescription = ex.Message };
            }
        }

        private void TryAddHeader(HttpRequestHeaders headers, string name, string value)
        {
            if (string.IsNullOrWhiteSpace(name) || value == null) return;
            try
            {
                // Try add with validation; if fails, use TryAddWithoutValidation
                if (!headers.TryAddWithoutValidation(name, value))
                {
                    headers.TryAddWithoutValidation(name, value);
                }
            }
            catch
            {
                try { headers.TryAddWithoutValidation(name, value); } catch { }
            }
        }
    }

    #region public calss
    /// <summary>
    /// Http请求参考类
    /// </summary>
    public class HttpItem
    {
        /// <summary>
        /// 请求URL必须填写
        /// </summary>
        public string URL { get; set; }
        string _Method = "GET";
        /// <summary>
        /// 请求方式默认为GET方式,当为POST方式时必须设置Postdata的值
        /// </summary>
        public string Method
        {
            get { return _Method; }
            set { _Method = value; }
        }
        int _Timeout = 100000;
        /// <summary>
        /// 默认请求超时时间（毫秒）
        /// </summary>
        public int Timeout
        {
            get { return _Timeout; }
            set { _Timeout = value; }
        }
        int _ReadWriteTimeout = 30000;
        /// <summary>
        /// 默认写入Post数据超时间
        /// </summary>
        public int ReadWriteTimeout
        {
            get { return _ReadWriteTimeout; }
            set { _ReadWriteTimeout = value; }
        }
        /// <summary>
        /// 设置Host的标头信息
        /// </summary>
        public string Host { get; set; }
        Boolean _KeepAlive = true;
        /// <summary>
        ///  获取或设置一个值，该值指示是否与 Internet 资源建立持久性连接默认为true。
        /// </summary>
        public Boolean KeepAlive
        {
            get { return _KeepAlive; }
            set { _KeepAlive = value; }
        }
        string _Accept = "text/html, application/xhtml+xml, */*";
        /// <summary>
        /// 请求标头值 默认为text/html, application/xhtml+xml, */*
        /// </summary>
        public string Accept
        {
            get { return _Accept; }
            set { _Accept = value; }
        }
        string _ContentType = "text/html";
        /// <summary>
        /// 请求返回类型默认 text/html
        /// </summary>
        public string ContentType
        {
            get { return _ContentType; }
            set { _ContentType = value; }
        }
        string _UserAgent = "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)";
        /// <summary>
        /// 客户端访问信息默认Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)
        /// </summary>
        public string UserAgent
        {
            get { return _UserAgent; }
            set { _UserAgent = value; }
        }
        /// <summary>
        /// 返回数据编码默认为NUll,可以自动识别,一般为utf-8,gbk,gb2312
        /// </summary>
        public Encoding Encoding { get; set; }
        private PostDataType _PostDataType = PostDataType.String;
        /// <summary>
        /// Post的数据类型
        /// </summary>
        public PostDataType PostDataType
        {
            get { return _PostDataType; }
            set { _PostDataType = value; }
        }
        /// <summary>
        /// Post请求时要发送的字符串Post数据
        /// </summary>
        public string Postdata { get; set; }
        /// <summary>
        /// Post请求时要发送的Byte类型的Post数据
        /// </summary>
        public byte[] PostdataByte { get; set; }
        /// <summary>
        /// Cookie对象集合
        /// </summary>
        public CookieCollection CookieCollection { get; set; }
        /// <summary>
        /// 请求时的Cookie
        /// </summary>
        public string Cookie { get; set; }
        /// <summary>
        /// 来源地址，上次访问地址
        /// </summary>
        public string Referer { get; set; }
        /// <summary>
        /// 证书绝对路径
        /// </summary>
        public string CerPath { get; set; }
        /// <summary>
        /// 设置代理对象，不想使用IE默认配置就设置为Null，而且不要设置ProxyIp
        /// </summary>
        public WebProxy WebProxy { get; set; }
        private Boolean isToLower = false;
        /// <summary>
        /// 是否设置为全文小写，默认为不转化
        /// </summary>
        public Boolean IsToLower
        {
            get { return isToLower; }
            set { isToLower = value; }
        }
        private Boolean allowautoredirect = false;
        /// <summary>
        /// 支持跳转页面，查询结果将是跳转后的页面，默认是不跳转
        /// </summary>
        public Boolean Allowautoredirect
        {
            get { return allowautoredirect; }
            set { allowautoredirect = value; }
        }
        private int connectionlimit = 1024;
        /// <summary>
        /// 最大连接数
        /// </summary>
        public int Connectionlimit
        {
            get { return connectionlimit; }
            set { connectionlimit = value; }
        }
        /// <summary>
        /// 代理Proxy 服务器用户名
        /// </summary>
        public string ProxyUserName { get; set; }
        /// <summary>
        /// 代理 服务器密码
        /// </summary>
        public string ProxyPwd { get; set; }
        /// <summary>
        /// 代理 服务IP,如果要使用IE代理就设置为ieproxy
        /// </summary>
        public string ProxyIp { get; set; }
        private ResultType resulttype = ResultType.String;
        /// <summary>
        /// 设置返回类型String和Byte
        /// </summary>
        public ResultType ResultType
        {
            get { return resulttype; }
            set { resulttype = value; }
        }
        private WebHeaderCollection header = new WebHeaderCollection();
        /// <summary>
        /// header对象
        /// </summary>
        public WebHeaderCollection Header
        {
            get { return header; }
            set { header = value; }
        }
        /// <summary>
        //     获取或设置用于请求的 HTTP 版本。返回结果:用于请求的 HTTP 版本。默认为 System.Net.HttpVersion.Version11。
        /// </summary>
        public Version ProtocolVersion { get; set; }
        private Boolean _expect100continue = false;
        /// <summary>
        ///  获取或设置一个 System.Boolean 值，该值确定是否使用 100-Continue 行为。如果 POST 请求需要 100-Continue 响应，则为 true；否则为 false。默认值为 false。
        /// </summary>
        public Boolean Expect100Continue
        {
            get { return _expect100continue; }
            set { _expect100continue = value; }
        }
        /// <summary>
        /// 设置509证书集合
        /// </summary>
        public X509CertificateCollection ClentCertificates { get; set; }
        /// <summary>
        /// 设置或获取Post参数编码,默认的为Default编码
        /// </summary>
        public Encoding PostEncoding { get; set; }
        private ResultCookieType _ResultCookieType = ResultCookieType.String;
        /// <summary>
        /// Cookie返回类型,默认的是只返回字符串类型
        /// </summary>
        public ResultCookieType ResultCookieType
        {
            get { return _ResultCookieType; }
            set { _ResultCookieType = value; }
        }
        private ICredentials _ICredentials = CredentialCache.DefaultCredentials;
        /// <summary>
        /// 获取或设置请求的身份验证信息。
        /// </summary>
        public ICredentials ICredentials
        {
            get { return _ICredentials; }
            set { _ICredentials = value; }
        }
        /// <summary>
        /// 设置请求将跟随的重定向的最大数目
        /// </summary>
        public int MaximumAutomaticRedirections { get; set; }
        private DateTime? _IfModifiedSince = null;
        /// <summary>
        /// 获取和设置IfModifiedSince，默认为当前日期和时间
        /// </summary>
        public DateTime? IfModifiedSince
        {
            get { return _IfModifiedSince; }
            set { _IfModifiedSince = value; }
        }
        #region ip-port
        private IPEndPoint _IPEndPoint = null;
        /// <summary>
        /// 设置本地的出口ip和端口
        /// </summary>]
        /// <example>
        ///item.IPEndPoint = new IPEndPoint(IPAddress.Parse("192.168.1.1"),80);
        /// </example>
        public IPEndPoint IPEndPoint
        {
            get { return _IPEndPoint; }
            set { _IPEndPoint = value; }
        }
        #endregion

        private bool _isReset = false;
        /// <summary>
        /// 是否重置request,response的值，默认不重置，当设置为True时request,response将被设置为Null
        /// </summary>
        public bool IsReset
        {
            get { return _isReset; }
            set { _isReset = value; }
        }

        /// <summary>
        /// 是否接受无效/自签名服务器证书（危险，默认为 false）
        /// </summary>
        public bool AllowInvalidCertificate { get; set; } = false;
    }
    /// <summary>
    /// Http返回参数类
    /// </summary>
    public class HttpResult
    {
        /// <summary>
        /// Http请求返回的Cookie
        /// </summary>
        public string Cookie { get; set; }
        /// <summary>
        /// Cookie对象集合
        /// </summary>
        public CookieCollection CookieCollection { get; set; }
        private string _html = string.Empty;
        /// <summary>
        /// 返回的String类型数据 只有ResultType.String时才返回数据，其它情况为空
        /// </summary>
        public string Html
        {
            get { return _html; }
            set { _html = value; }
        }
        /// <summary>
        /// 返回的Byte数组 只有ResultType.Byte时才返回数据，其它情况为空
        /// </summary>
        public byte[] ResultByte { get; set; }
        /// <summary>
        /// header对象
        /// </summary>
        public WebHeaderCollection Header { get; set; }
        /// <summary>
        /// 返回状态说明
        /// </summary>
        public string StatusDescription { get; set; }
        /// <summary>
        /// 返回状态码,默认为OK
        /// </summary>
        public HttpStatusCode StatusCode { get; set; }
        /// <summary>
        /// 最后访问的URl
        /// </summary>
        public string ResponseUri { get; set; }
        /// <summary>
        /// 获取重定向的URl
        /// </summary>
        public string RedirectUrl
        {
            get
            {
                try
                {
                    if (Header != null && Header.Count > 0)
                    {
                        if (Header.AllKeys.Any(k => k.ToLower().Contains("location")))
                        {
                            string baseurl = Header["location"].ToString().Trim();
                            string locationurl = baseurl.ToLower();
                            if (!string.IsNullOrWhiteSpace(locationurl))
                            {
                                bool b = locationurl.StartsWith("http://") || locationurl.StartsWith("https://");
                                if (!b)
                                {
                                    baseurl = new Uri(new Uri(ResponseUri), baseurl).AbsoluteUri;
                                }
                            }
                            return baseurl;
                        }
                    }
                }
                catch { }
                return string.Empty;
            }
        }
    }
    /// <summary>
    /// 返回类型
    /// </summary>
    public enum ResultType
    {
        /// <summary>
        /// 表示只返回字符串 只有Html有数据
        /// </summary>
        String,
        /// <summary>
        /// 表示返回字符串和字节流 ResultByte和Html都有数据返回
        /// </summary>
        Byte
    }
    /// <summary>
    /// Post的数据格式默认为string
    /// </summary>
    public enum PostDataType
    {
        /// <summary>
        /// 字符串类型，这时编码Encoding可不设置
        /// </summary>
        String,
        /// <summary>
        /// Byte类型，需要设置PostdataByte参数的值编码Encoding可设置为空
        /// </summary>
        Byte,
        /// <summary>
        /// 传文件，Postdata必须设置为文件的绝对路径，必须设置Encoding的值
        /// </summary>
        FilePath
    }
    /// <summary>
    /// Cookie返回类型
    /// </summary>
    public enum ResultCookieType
    {
        /// <summary>
        /// 只返回字符串类型的Cookie
        /// </summary>
        String,
        /// <summary>
        /// CookieCollection格式的Cookie集合同时也返回String类型的cookie
        /// </summary>
        CookieCollection
    }
    #endregion
}
