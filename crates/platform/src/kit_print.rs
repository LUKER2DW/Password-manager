//! Print the app-generated emergency kit through Windows without handing a file to a viewer.

use anyhow::{Result, anyhow, ensure};
use raw_window_handle::RawWindowHandle;
use windows::{
    Data::Pdf::{PdfDocument, PdfPage, PdfPageRenderOptions},
    Graphics::Imaging::BitmapEncoder,
    Storage::Streams::{DataReader, DataWriter, InMemoryRandomAccessStream},
    Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
};
use windows_sys::Win32::{
    Foundation::{GlobalFree, HWND},
    Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteDC, GetDeviceCaps, HDC,
        HORZRES, LOGPIXELSX, LOGPIXELSY, SRCCOPY, StretchDIBits, VERTRES,
    },
    Storage::Xps::{AbortDoc, DOCINFOW, EndDoc, EndPage, StartDocW, StartPage},
    UI::Controls::Dialogs::{
        CommDlgExtendedError, PD_DISABLEPRINTTOFILE, PD_HIDEPRINTTOFILE, PD_NOPAGENUMS,
        PD_NOSELECTION, PD_RETURNDC, PD_USEDEVMODECOPIESANDCOLLATE, PRINTDLGW, PrintDlgW,
    },
};
use zeroize::Zeroizing;

/// A printer selected in the Windows print dialog, exclusively owned by one print operation.
#[derive(Debug)]
pub struct Printer(HDC);

// SAFETY: a printer DC can be used on another thread when access is serialized. This handle
// has one owner, and `send` takes it by value. The UI never uses it after moving it to the worker.
#[allow(unsafe_code)]
unsafe impl Send for Printer {}

impl Printer {
    /// Choose the printer on the window's thread. Cancelling returns `None`.
    #[allow(unsafe_code)]
    pub fn choose(owner: RawWindowHandle) -> Result<Option<Self>> {
        let RawWindowHandle::Win32(owner) = owner else {
            return Err(anyhow!("the Vault window is unavailable"));
        };
        let mut dialog = PRINTDLGW {
            lStructSize: std::mem::size_of::<PRINTDLGW>() as u32,
            hwndOwner: owner.hwnd.get() as HWND,
            Flags: PD_RETURNDC
                | PD_NOSELECTION
                | PD_NOPAGENUMS
                | PD_USEDEVMODECOPIESANDCOLLATE
                | PD_DISABLEPRINTTOFILE
                | PD_HIDEPRINTTOFILE,
            nCopies: 1,
            ..Default::default()
        };
        // SAFETY: the structure and owner are valid during the modal call. With no input
        // handles, any non-null device settings returned by Windows must be freed here.
        let (accepted, failure) = unsafe {
            let accepted = PrintDlgW(&mut dialog) != 0;
            let failure = if accepted { 0 } else { CommDlgExtendedError() };
            for handle in [dialog.hDevMode, dialog.hDevNames] {
                if !handle.is_null() {
                    GlobalFree(handle);
                }
            }
            (accepted, failure)
        };
        let dc = (!dialog.hDC.is_null()).then(|| Self(dialog.hDC));
        ensure!(failure == 0, "Windows print dialog error {failure:#x}");
        if accepted {
            dc.map(Some)
                .ok_or_else(|| anyhow!("the printer supplied no device context"))
        } else {
            Ok(None)
        }
    }

    /// Render the kit from memory on a worker thread and spool it under a generic title.
    #[allow(unsafe_code)]
    pub fn send(self, pdf: Zeroizing<Vec<u8>>) -> Result<()> {
        let _runtime = Runtime::initialize()?;
        let document = load(&pdf)?;
        drop(pdf);
        let pages = document.PageCount()?;
        ensure!((1..=4).contains(&pages), "unexpected number of kit pages");
        let job = PrintJob::start(&self)?;
        for index in 0..pages {
            let bitmap = rasterize(&document.GetPage(index)?)?;
            // SAFETY: the active job has exclusive use of a live printer DC.
            let started = unsafe { StartPage(self.0) };
            ensure!(started > 0, "the printer could not start a page");
            self.draw(&bitmap)?;
            // SAFETY: this DC has a page open after StartPage succeeded.
            let ended = unsafe { EndPage(self.0) };
            ensure!(ended > 0, "the printer could not finish a page");
        }
        job.finish()
    }

    #[allow(unsafe_code)]
    fn draw(&self, bitmap: &Bitmap) -> Result<()> {
        let cap = |index: u32| {
            // SAFETY: the live printer DC is exclusively owned by self for this call.
            unsafe { GetDeviceCaps(self.0, index as i32) }
        };
        let (width, height) = (cap(HORZRES), cap(VERTRES));
        let (x_dpi, y_dpi) = (cap(LOGPIXELSX), cap(LOGPIXELSY));
        ensure!(
            width > 0 && height > 0 && x_dpi > 0 && y_dpi > 0,
            "invalid printable area"
        );
        // Preserve proportions even on a printer with unequal horizontal and vertical DPI.
        let target_width = f64::from(bitmap.width) * f64::from(x_dpi);
        let target_height = f64::from(bitmap.height) * f64::from(y_dpi);
        let scale = (f64::from(width) / target_width).min(f64::from(height) / target_height);
        let w = ((target_width * scale).floor() as i32).clamp(1, width);
        let h = ((target_height * scale).floor() as i32).clamp(1, height);
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: bitmap.width,
                biHeight: -bitmap.height,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: bitmap has width * height * 4 bytes in top-down BGRX order. The info
        // and pixels remain alive through the synchronous call on the active printer DC.
        let copied = unsafe {
            StretchDIBits(
                self.0,
                (width - w) / 2,
                (height - h) / 2,
                w,
                h,
                0,
                0,
                bitmap.width,
                bitmap.height,
                bitmap.pixels.as_ptr().cast(),
                &info,
                DIB_RGB_COLORS,
                SRCCOPY,
            )
        };
        ensure!(copied > 0, "the printer refused the kit page image");
        Ok(())
    }
}

impl Drop for Printer {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the print dialog created this DC for us. There is no other owner.
        unsafe { DeleteDC(self.0) };
    }
}

struct PrintJob<'a> {
    printer: &'a Printer,
    active: bool,
}

impl<'a> PrintJob<'a> {
    #[allow(unsafe_code)]
    fn start(printer: &'a Printer) -> Result<Self> {
        let title: Vec<u16> = "Vault emergency kit\0".encode_utf16().collect();
        let info = DOCINFOW {
            cbSize: std::mem::size_of::<DOCINFOW>() as i32,
            lpszDocName: title.as_ptr(),
            ..Default::default()
        };
        // SAFETY: the printer owns the DC and the title and info outlive StartDocW.
        let started = unsafe { StartDocW(printer.0, &info) };
        ensure!(started > 0, "the printer could not start the job");
        Ok(Self {
            printer,
            active: true,
        })
    }

    #[allow(unsafe_code)]
    fn finish(mut self) -> Result<()> {
        // SAFETY: the job started successfully and its Printer still owns the DC.
        let ended = unsafe { EndDoc(self.printer.0) };
        ensure!(ended > 0, "the printer could not finish the job");
        self.active = false;
        Ok(())
    }
}

impl Drop for PrintJob<'_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.active {
            // SAFETY: the job borrows the live DC until EndDoc or AbortDoc is called.
            unsafe { AbortDoc(self.printer.0) };
        }
    }
}

struct Runtime;

impl Runtime {
    #[allow(unsafe_code)]
    fn initialize() -> Result<Self> {
        // SAFETY: runs on the printing worker, with matching RoUninitialize on the same thread.
        unsafe { RoInitialize(RO_INIT_MULTITHREADED) }?;
        Ok(Self)
    }
}

impl Drop for Runtime {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: this guard is local to the thread that initialized the runtime.
        unsafe { RoUninitialize() };
    }
}

fn load(pdf: &[u8]) -> Result<PdfDocument> {
    let input = InMemoryRandomAccessStream::new()?;
    let writer = DataWriter::CreateDataWriter(&input.GetOutputStreamAt(0)?)?;
    writer.WriteBytes(pdf)?;
    ensure!(
        writer.StoreAsync()?.join()? as usize == pdf.len(),
        "incomplete kit stream"
    );
    writer.DetachStream()?;
    Ok(PdfDocument::LoadFromStreamAsync(&input)?.join()?)
}

struct Bitmap {
    width: i32,
    height: i32,
    pixels: Zeroizing<Vec<u8>>,
}

fn rasterize(page: &PdfPage) -> Result<Bitmap> {
    const MAX_IMAGE: u64 = 40 * 1024 * 1024;
    let output = InMemoryRandomAccessStream::new()?;
    let options = PdfPageRenderOptions::new()?;
    options.SetDestinationWidth(2480)?; // A4 at about 300 dpi.
    options.SetBitmapEncoderId(BitmapEncoder::PngEncoderId()?)?;
    page.RenderWithOptionsToStreamAsync(&output, &options)?
        .join()?;
    let size = output.Size()?;
    ensure!(
        (1..=MAX_IMAGE).contains(&size),
        "invalid rendered kit image size"
    );
    let size = u32::try_from(size)?;
    let reader = DataReader::CreateDataReader(&output.GetInputStreamAt(0)?)?;
    ensure!(
        reader.LoadAsync(size)?.join()? == size,
        "incomplete rendered kit page"
    );
    let mut png = Zeroizing::new(vec![0; size as usize]);
    reader.ReadBytes(&mut png)?;
    let mut decoder =
        image::ImageReader::with_format(std::io::Cursor::new(&*png), image::ImageFormat::Png);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(2480);
    limits.max_image_height = Some(3600);
    limits.max_alloc = Some(MAX_IMAGE);
    decoder.limits(limits);
    let image = decoder.decode()?.into_rgba8();
    let width = i32::try_from(image.width())?;
    let height = i32::try_from(image.height())?;
    ensure!(width > 0 && height > 0, "empty rendered kit page");
    let mut pixels = Zeroizing::new(image.into_raw());
    for pixel in pixels.as_chunks_mut::<4>().0 {
        let alpha = u32::from(pixel[3]);
        let on_white = |channel| ((u32::from(channel) * alpha + 255 * (255 - alpha)) / 255) as u8;
        (pixel[0], pixel[1], pixel[2], pixel[3]) = (
            on_white(pixel[2]),
            on_white(pixel[1]),
            on_white(pixel[0]),
            0,
        );
    }
    Ok(Bitmap {
        width,
        height,
        pixels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kit_pdf::{KitContents, render};

    #[test]
    fn the_windows_renderer_draws_the_kit_without_a_file_or_printer() {
        let _runtime = Runtime::initialize().unwrap();
        let kit = render(&KitContents {
            secret_key: "S0-AAAAAAA-BBBBBBB-CCCCCCC-DDDDDDD",
            parts: Some(["A0-AAAAAAA", "B0-BBBBBBB", "C0-CCCCCCC"]),
            vault_id: "test vault",
            created_at: 0,
            filled: false,
            part_c_elsewhere: false,
        });
        let document = load(&kit).unwrap();
        assert_eq!(document.PageCount().unwrap(), 4);
        let bitmap = rasterize(&document.GetPage(0).unwrap()).unwrap();
        assert_eq!(bitmap.width, 2480);
        assert!(bitmap.height > bitmap.width);
        assert!(
            bitmap
                .pixels
                .as_chunks::<4>()
                .0
                .iter()
                .any(|pixel| pixel[0] < 64)
        );
    }
}
