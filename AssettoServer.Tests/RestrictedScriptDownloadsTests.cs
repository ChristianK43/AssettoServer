using AssettoServer.Server;
using Microsoft.AspNetCore.Mvc;

namespace AssettoServer.Tests;

public class RestrictedScriptDownloadsTests
{
    [Test]
    public void DownloadsRequireALiveUnrevokedConnection()
    {
        var downloads = new RestrictedScriptDownloads();
        var owner = new object();
        var otherOwner = new object();
        var alive = true;
        var content = new ContentResult { Content = "admin script" };
        var token = downloads.Add(owner, () => alive, () => content);
        var otherToken = downloads.Add(otherOwner, () => true, () => content);

        Assert.Multiple(() =>
        {
            Assert.That(token, Has.Length.EqualTo(64));
            Assert.That(downloads.Get("unknown"), Is.Null);
            Assert.That(downloads.Get(token), Is.SameAs(content));
            Assert.That(downloads.Get(token), Is.SameAs(content));
        });

        downloads.Revoke(owner);
        Assert.Multiple(() =>
        {
            Assert.That(downloads.Get(token), Is.Null);
            Assert.That(downloads.Get(otherToken), Is.SameAs(content));
        });

        var expiredToken = downloads.Add(owner, () => alive, () => content);
        alive = false;
        Assert.That(downloads.Get(expiredToken), Is.Null);
        alive = true;
        Assert.That(downloads.Get(expiredToken), Is.Null);
    }
}
