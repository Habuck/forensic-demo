import AVFoundation
import AppKit
import CoreImage
import Foundation

/// Chụp 1 khung từ camera trước sau khi AE/AWB ổn — tránh frame đen.
final class FrontCam: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
    let dest: URL
    let session = AVCaptureSession()
    let done = DispatchSemaphore(value: 0)
    private var wrote = false
    private var frames = 0
    private let started = Date()
    private let minWarmup: TimeInterval = 1.1
    private let skipFrames = 20
    private let ctx = CIContext(options: [.useSoftwareRenderer: false])

    init(dest: URL) {
        self.dest = dest
        super.init()
    }

    func start() -> Bool {
        session.beginConfiguration()
        session.sessionPreset = .high
        let cam =
            AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .front)
            ?? AVCaptureDevice.default(for: .video)
        guard let cam, let input = try? AVCaptureDeviceInput(device: cam) else {
            return false
        }
        try? cam.lockForConfiguration()
        if cam.isExposureModeSupported(.continuousAutoExposure) {
            cam.exposureMode = .continuousAutoExposure
        }
        if cam.isWhiteBalanceModeSupported(.continuousAutoWhiteBalance) {
            cam.whiteBalanceMode = .continuousAutoWhiteBalance
        }
        if cam.isFocusModeSupported(.continuousAutoFocus) {
            cam.focusMode = .continuousAutoFocus
        }
        cam.unlockForConfiguration()
        if session.canAddInput(input) { session.addInput(input) }
        let output = AVCaptureVideoDataOutput()
        output.alwaysDiscardsLateVideoFrames = true
        output.setSampleBufferDelegate(self, queue: DispatchQueue(label: "dfir.frontcam"))
        if session.canAddOutput(output) { session.addOutput(output) }
        if let conn = output.connection(with: .video), conn.isVideoMirroringSupported {
            conn.isVideoMirrored = true
        }
        session.commitConfiguration()
        session.startRunning()
        return true
    }

    func luma(_ image: CIImage) -> Double {
        guard let filter = CIFilter(name: "CIAreaAverage") else { return 1 }
        filter.setValue(image, forKey: kCIInputImageKey)
        filter.setValue(CIVector(cgRect: image.extent), forKey: kCIInputExtentKey)
        guard let out = filter.outputImage else { return 1 }
        var pixel = [UInt8](repeating: 0, count: 4)
        ctx.render(
            out,
            toBitmap: &pixel,
            rowBytes: 4,
            bounds: CGRect(x: 0, y: 0, width: 1, height: 1),
            format: .RGBA8,
            colorSpace: CGColorSpaceCreateDeviceRGB()
        )
        return (0.299 * Double(pixel[0]) + 0.587 * Double(pixel[1]) + 0.114 * Double(pixel[2])) / 255.0
    }

    func captureOutput(
        _ output: AVCaptureOutput,
        didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        if wrote { return }
        frames += 1
        let elapsed = Date().timeIntervalSince(started)
        if elapsed < minWarmup || frames < skipFrames { return }
        guard let buf = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        let ci = CIImage(cvImageBuffer: buf)
        // Frame quá tối → đợi AE; sau 2.8s lấy luôn (phòng tối thật).
        if luma(ci) < 0.07 && elapsed < 2.8 { return }

        wrote = true
        let rep = NSCIImageRep(ciImage: ci)
        let img = NSImage(size: rep.size)
        img.addRepresentation(rep)
        guard
            let tiff = img.tiffRepresentation,
            let bitmap = NSBitmapImageRep(data: tiff),
            let jpeg = bitmap.representation(using: .jpeg, properties: [.compressionFactor: 0.82])
        else {
            session.stopRunning()
            done.signal()
            return
        }
        try? jpeg.write(to: dest)
        session.stopRunning()
        done.signal()
    }
}

let path = CommandLine.arguments.count > 1
    ? CommandLine.arguments[1]
    : "/tmp/dfir_front_cam.jpg"
let dest = URL(fileURLWithPath: path)
let cam = FrontCam(dest: dest)
guard cam.start() else {
    fputs("no-camera\n", stderr)
    exit(2)
}
DispatchQueue.global().async {
    _ = cam.done.wait(timeout: .now() + 12)
    CFRunLoopStop(CFRunLoopGetMain())
}
CFRunLoopRun()
exit(FileManager.default.fileExists(atPath: path) ? 0 : 1)
